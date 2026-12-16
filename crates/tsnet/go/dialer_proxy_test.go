//go:build ctstest

package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/tailscale/net/netmon"
	"github.com/metacubex/tailscale/net/netx"
	"github.com/metacubex/tailscale/net/portmapper"
	"github.com/metacubex/tailscale/net/portmapper/portmappertype"
	"github.com/metacubex/tailscale/tailcfg"
	"github.com/metacubex/tailscale/types/logger"
	"github.com/metacubex/tailscale/util/eventbus"
)

// dialerProxy stands in for Concord with a dialer-proxy that reaches upstream and cannot open a
// UDP association: it carries streams to upstream, records every other request and refuses it.
type dialerProxy struct {
	upstream string

	mu       sync.Mutex
	streams  []string
	sessions []string
	prepared []string
	conns    map[int64]*carriedConn
	nextID   int64
}

type carriedConn struct {
	conn net.Conn
	mu   sync.Mutex
	got  []byte
	eof  bool
}

func startDialerProxy(t *testing.T, upstream string) *dialerProxy {
	t.Helper()
	p := &dialerProxy{upstream: upstream, conns: map[int64]*carriedConn{}, nextID: 1 << 40}
	setTestViaOps(&testViaOps{
		prepare: func(addr string) bool {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.prepared = append(p.prepared, addr)
			return false
		},
		open:  p.open,
		read:  p.read,
		write: p.write,
		close: p.close,
	})
	t.Cleanup(func() {
		setTestViaOps(nil)
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, c := range p.conns {
			c.conn.Close()
		}
	})
	return p
}

func (p *dialerProxy) open(flags int32, addr string, _ int64) int64 {
	p.mu.Lock()
	if flags != 0 {
		p.sessions = append(p.sessions, addr)
		p.mu.Unlock()
		return 0
	}
	p.streams = append(p.streams, addr)
	p.mu.Unlock()
	if addr != p.upstream {
		return 0
	}
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return 0
	}
	c := &carriedConn{conn: conn}
	p.mu.Lock()
	p.nextID++
	id := p.nextID
	p.conns[id] = c
	p.mu.Unlock()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := conn.Read(buf)
			c.mu.Lock()
			c.got = append(c.got, buf[:n]...)
			c.eof = err != nil
			c.mu.Unlock()
			testConnReady(id, true, false)
			if err != nil {
				return
			}
		}
	}()
	return id
}

func (p *dialerProxy) find(id int64) *carriedConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.conns[id]
}

func (p *dialerProxy) read(id int64, buf []byte) (int64, string) {
	c := p.find(id)
	if c == nil {
		return testIoClosed, ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.got) == 0 {
		if c.eof {
			return 0, ""
		}
		return testIoAgain, ""
	}
	n := copy(buf, c.got)
	c.got = c.got[n:]
	return int64(n), ""
}

func (p *dialerProxy) write(id int64, data []byte, _ string) int64 {
	c := p.find(id)
	if c == nil {
		return testIoClosed
	}
	n, err := c.conn.Write(data)
	if err != nil {
		return testIoFailed
	}
	return int64(n)
}

func (p *dialerProxy) close(id int64) {
	p.mu.Lock()
	c := p.conns[id]
	delete(p.conns, id)
	p.mu.Unlock()
	if c != nil {
		c.conn.Close()
	}
}

func (p *dialerProxy) asked(addr string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Contains(p.streams, addr)
}

func (p *dialerProxy) preparedUnspecified() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.ContainsFunc(p.prepared, func(addr string) bool {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return false
		}
		if host == "" {
			return true
		}
		ip, err := netip.ParseAddr(host)
		return err == nil && ip.IsUnspecified()
	})
}

func countingListener(t *testing.T) (net.Listener, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted := new(atomic.Int64)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			c.Close()
		}
	}()
	return ln, accepted
}

func viaNodeJSON(t *testing.T, controlURL string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"hostname":        "test",
		"control_url":     controlURL,
		"auth_key":        "tskey-auth-test",
		"state_dir":       t.TempDir(),
		"state_in_memory": true,
		"ephemeral":       true,
		"via":             true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestADialerProxyCarriesControlAndDERPAndTheDeviceCarriesUDP(t *testing.T) {
	derp, direct := countingListener(t)
	derpAddr := derp.Addr().(*net.TCPAddr)
	control := startFakeControl(t, "tskey-auth-test")
	control.derp = &tailcfg.DERPMap{
		OmitDefaultRegions: true,
		Regions: map[int]*tailcfg.DERPRegion{1: {
			RegionID:   1,
			RegionCode: "test",
			Nodes: []*tailcfg.DERPNode{{
				Name:             "1a",
				RegionID:         1,
				HostName:         "derp.fake.test",
				IPv4:             "127.0.0.1",
				IPv6:             "none",
				STUNPort:         -1,
				DERPPort:         derpAddr.Port,
				InsecureForTests: true,
			}},
		}},
	}
	controlURL, err := url.Parse(control.server.URL)
	if err != nil {
		t.Fatal(err)
	}

	testReset()
	proxy := startDialerProxy(t, controlURL.Host)
	h := startNode(t, viaNodeJSON(t, control.server.URL))
	defer stopAndWatch(t, h)

	deadline := time.Now().Add(30 * time.Second)
	for !proxy.asked(controlURL.Host) || !proxy.asked(derpAddr.String()) {
		if testFailedEvents() != 0 {
			t.Fatalf("the node did not start: %s", testLastFailure())
		}
		if time.Now().After(deadline) {
			proxy.mu.Lock()
			t.Fatalf("streams asked of the dialer-proxy: %v, want control %s and DERP %s", proxy.streams, controlURL.Host, derpAddr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !proxy.preparedUnspecified() {
		t.Errorf("no UDP socket was bound on the device; prepared %v", proxy.prepared)
	}
	proxy.mu.Lock()
	sessions := slices.Clone(proxy.sessions)
	proxy.mu.Unlock()
	if len(sessions) != 0 {
		t.Errorf("UDP sessions asked of the dialer-proxy: %v", sessions)
	}
	if n := direct.Load(); n != 0 {
		t.Errorf("%d connections reached DERP without the dialer-proxy", n)
	}
}

func capturePortMapperDial(t *testing.T) func() netx.DialFunc {
	t.Helper()
	original, ok := portmappertype.HookNewPortMapper.GetOk()
	if !ok {
		t.Fatal("the portmapper is not linked")
	}
	dialers := make(chan netx.DialFunc, 1)
	t.Cleanup(portmappertype.HookNewPortMapper.SetForTest(func(logf logger.Logf, bus *eventbus.Bus, mon *netmon.Monitor, dial netx.DialFunc, listen netx.ListenPacketFunc, disableUPnP, onlyTCP443 func() bool) portmappertype.Client {
		select {
		case dialers <- dial:
		default:
		}
		return original(logf, bus, mon, dial, listen, disableUPnP, onlyTCP443)
	}))
	return func() netx.DialFunc {
		t.Helper()
		select {
		case dial := <-dialers:
			return dial
		case <-time.After(10 * time.Second):
			t.Fatalf("the node made no portmapper (failure: %s)", testLastFailure())
			return nil
		}
	}
}

func TestStoppingANodeWithoutADialerProxyClosesItsPortMappersConnection(t *testing.T) {
	portMapperDial := capturePortMapperDial(t)
	gateway, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	ended := make(chan error, 1)
	go func() {
		c, err := gateway.Accept()
		if err != nil {
			ended <- err
			return
		}
		defer c.Close()
		_, err = io.Copy(io.Discard, c)
		ended <- err
	}()

	testReset()
	h := startNode(t, nodeJSON(t, t.TempDir(), true))
	stopped := false
	defer func() {
		if !stopped {
			testStop(h)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := portMapperDial()(ctx, "tcp", gateway.Addr().String())
	if err != nil {
		t.Fatalf("dialing the gateway: %v", err)
	}
	defer conn.Close()
	select {
	case err := <-ended:
		t.Fatalf("the connection ended before the node stopped: %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	stopped = true
	stopAndWatch(t, h)
	select {
	case err := <-ended:
		if err != nil {
			t.Fatalf("the gateway's side of the connection: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the port mapper's connection outlived the node")
	}
}

func TestPortMappingUnderADialerProxyDialsTheGatewayFromTheDevice(t *testing.T) {
	portMapperDial := capturePortMapperDial(t)
	gateway, accepted := countingListener(t)
	addr := gateway.Addr().String()
	testReset()
	proxy := startDialerProxy(t, "")
	h := startNode(t, viaNodeJSON(t, deadControl))
	defer stopAndWatch(t, h)

	dial := portMapperDial()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		t.Fatalf("dialing the gateway: %v", err)
	}
	conn.Close()
	eventually(t, "the gateway to see the connection", func() bool { return accepted.Load() == 1 })
	if proxy.asked(addr) {
		t.Fatal("the gateway was dialed through the dialer-proxy")
	}
}

type fakeIGD struct {
	location string
	deleting chan struct{}
	answer   chan struct{}
}

const wanIPConnection = "urn:schemas-upnp-org:service:WANIPConnection:1"

func igdDescription(service, controlURL string) string {
	return `<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>` +
		`<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><deviceList><device>` +
		`<deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType><deviceList><device>` +
		`<deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType><serviceList><service>` +
		`<serviceType>` + service + `</serviceType><serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>` +
		`<controlURL>` + controlURL + `</controlURL><eventSubURL>/evt</eventSubURL><SCPDURL>/scpd.xml</SCPDURL>` +
		`</service></serviceList></device></deviceList></device></deviceList></device></root>`
}

func startFakeIGD(t *testing.T) *fakeIGD {
	t.Helper()
	g := &fakeIGD{deleting: make(chan struct{}, 1), answer: make(chan struct{})}
	const service = wanIPConnection
	reply := func(w http.ResponseWriter, action, body string) {
		io.WriteString(w, `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:`+
			action+`Response xmlns:u="`+service+`">`+body+`</u:`+action+`Response></s:Body></s:Envelope>`)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		action := r.Header.Get("SOAPACTION")
		switch {
		case r.URL.Path == "/desc.xml":
			io.WriteString(w, igdDescription(service, "/ctl"))
		case strings.Contains(action, "#AddPortMapping"):
			reply(w, "AddPortMapping", "")
		case strings.Contains(action, "#GetExternalIPAddress"):
			reply(w, "GetExternalIPAddress", "<NewExternalIPAddress>203.0.113.7</NewExternalIPAddress>")
		case strings.Contains(action, "#DeletePortMapping"):
			select {
			case g.deleting <- struct{}{}:
			default:
			}
			<-g.answer
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	g.location = server.URL + "/desc.xml"
	return g
}

type ssdpConn struct {
	location string
	replies  chan []byte
	closed   chan struct{}
	once     sync.Once
	mu       sync.Mutex
	deadline time.Time
}

func (c *ssdpConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr.String() == "127.0.0.1:1900" {
		select {
		case c.replies <- []byte("HTTP/1.1 200 OK\r\nLOCATION: " + c.location +
			"\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:test::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"):
		default:
		}
	}
	return len(p), nil
}

func (c *ssdpConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.mu.Lock()
		deadline := c.deadline
		c.mu.Unlock()
		if !deadline.IsZero() && time.Now().After(deadline) {
			return 0, nil, os.ErrDeadlineExceeded
		}
		select {
		case b := <-c.replies:
			return copy(p, b), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1900}, nil
		case <-c.closed:
			return 0, nil, net.ErrClosed
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (c *ssdpConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *ssdpConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
}

func (c *ssdpConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	return nil
}

func (c *ssdpConn) SetDeadline(t time.Time) error    { return c.SetReadDeadline(t) }
func (c *ssdpConn) SetWriteDeadline(time.Time) error { return nil }

func capturePortMapperBehindGateway(t *testing.T, location string) func() *portmapper.Client {
	t.Helper()
	original, ok := portmappertype.HookNewPortMapper.GetOk()
	if !ok {
		t.Fatal("the portmapper is not linked")
	}
	made := make(chan *portmapper.Client, 1)
	t.Cleanup(portmappertype.HookNewPortMapper.SetForTest(func(logf logger.Logf, bus *eventbus.Bus, mon *netmon.Monitor, dial netx.DialFunc, _ netx.ListenPacketFunc, disableUPnP, onlyTCP443 func() bool) portmappertype.Client {
		listen := func(context.Context, string, string) (net.PacketConn, error) {
			return &ssdpConn{location: location, replies: make(chan []byte, 8), closed: make(chan struct{})}, nil
		}
		pm := original(logf, bus, mon, dial, listen, disableUPnP, onlyTCP443).(*portmapper.Client)
		loopback := netip.MustParseAddr("127.0.0.1")
		pm.SetGatewayLookupFunc(func() (gw, self netip.Addr, ok bool) { return loopback, loopback, true })
		select {
		case made <- pm:
		default:
		}
		return pm
	}))
	return func() *portmapper.Client {
		t.Helper()
		select {
		case pm := <-made:
			return pm
		case <-time.After(10 * time.Second):
			t.Fatalf("the node made no portmapper (failure: %s)", testLastFailure())
			return nil
		}
	}
}

func TestUPnPUnderADialerProxyReachesOnlyTheGateway(t *testing.T) {
	for _, c := range []struct {
		name, service string
		redirect      bool
	}{
		{"a control URL on another host", wanIPConnection, false},
		{"a legacy control URL on another host", "urn:dslforum-org:service:WANIPConnection:1", false},
		{"a redirect to another host", wanIPConnection, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			other, err := net.Listen("tcp6", "[::1]:0")
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			var reached atomic.Int64
			go func() {
				for {
					conn, err := other.Accept()
					if err != nil {
						return
					}
					reached.Add(1)
					conn.Close()
				}
			}()
			elsewhere := "http://" + other.Addr().String()
			var described atomic.Int64
			gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/desc.xml" {
					http.NotFound(w, r)
					return
				}
				described.Add(1)
				if c.redirect {
					http.Redirect(w, r, elsewhere+"/desc.xml", http.StatusFound)
					return
				}
				io.WriteString(w, igdDescription(c.service, elsewhere+"/ctl"))
			}))
			defer gateway.Close()
			portMapper := capturePortMapperBehindGateway(t, gateway.URL+"/desc.xml")

			testReset()
			startDialerProxy(t, "")
			h := startNode(t, viaNodeJSON(t, deadControl))
			defer stopAndWatch(t, h)
			pm := portMapper()

			// A second description request means the first mapping attempt has ended.
			deadline := time.Now().Add(30 * time.Second)
			for described.Load() < 2 {
				if time.Now().After(deadline) {
					t.Fatalf("the gateway was asked for its description %d times, want 2", described.Load())
				}
				if _, err := pm.Probe(context.Background()); err != nil {
					t.Fatalf("probing the gateway: %v", err)
				}
				pm.GetCachedMappingOrStartCreatingOne()
				time.Sleep(100 * time.Millisecond)
			}
			if n := reached.Load(); n != 0 {
				t.Fatalf("%d connections left the device for a host other than the gateway", n)
			}
		})
	}
}

func TestANodeStopsWhileTheGatewayHoldsItsAnswerToAPortMappingDeletion(t *testing.T) {
	igd := startFakeIGD(t)
	portMapper := capturePortMapperBehindGateway(t, igd.location)

	testReset()
	startDialerProxy(t, "")
	h := startNode(t, viaNodeJSON(t, deadControl))
	stopped := make(chan struct{})
	stopping := false
	stop := func() {
		stopping = true
		go func() {
			defer close(stopped)
			testStop(h)
		}()
	}
	var answer sync.Once
	defer func() {
		answer.Do(func() { close(igd.answer) })
		if !stopping {
			stop()
		}
		<-stopped
	}()

	pm := portMapper()
	deadline := time.Now().Add(30 * time.Second)
	for !pm.HaveMapping() {
		if time.Now().After(deadline) {
			t.Fatal("the node got no mapping from the gateway")
		}
		if _, err := pm.Probe(context.Background()); err != nil {
			t.Fatalf("probing the gateway: %v", err)
		}
		pm.GetCachedMappingOrStartCreatingOne()
		time.Sleep(100 * time.Millisecond)
	}
	select {
	case <-igd.deleting:
		t.Fatal("the mapping was released before the node was asked to stop")
	default:
	}

	stop()
	select {
	case <-igd.deleting:
	case <-stopped:
		t.Fatal("the node stopped without asking the gateway to delete its mapping")
	case <-time.After(10 * time.Second):
		t.Fatal("stopping the node did not ask the gateway to delete its mapping")
	}
	select {
	case <-stopped:
	case <-time.After(15 * time.Second):
		t.Fatal("the node did not stop while the gateway held its answer to DeletePortMapping")
	}
}
