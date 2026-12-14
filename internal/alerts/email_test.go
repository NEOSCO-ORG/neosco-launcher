package alerts

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net"
	"net/http/httptest"
	"net/mail"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

func TestEmailValidation(t *testing.T) {
	mail := Email{Host: "smtp.example.test", Port: 587, Security: "starttls", User: "operator", Password: rand.Text(), From: "sender@example.test", To: "reader@example.test"}
	if !(Credentials{Email: &mail}).Valid("email") {
		t.Fatal("valid destination rejected")
	}
	for _, mutate := range []func(*Email){
		func(m *Email) { m.Security = "insecure" },
		func(m *Email) { m.Host = "smtp.example.test:25" },
		func(m *Email) { m.Port = 0 },
		func(m *Email) { m.To += "\r\nBcc: copy@example.test" },
		func(m *Email) { m.To += ",copy@example.test" },
		func(m *Email) { m.From = "Name <sender@example.test>" },
		func(m *Email) { m.Password = "" },
		func(m *Email) { m.User += "\x00" },
	} {
		bad := mail
		mutate(&bad)
		if (Credentials{Email: &bad}).Valid("email") {
			t.Fatal("invalid destination accepted")
		}
	}
	if (Credentials{Email: &mail, URL: "https://example.test"}).Valid("slack") {
		t.Fatal("mixed credentials")
	}
}

// A local submission server observes the SMTP exchange and accepts one letter.
// Only the fixture certificate is trusted by the positive cases.
func TestMailSubmission(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	trust := x509.NewCertPool()
	trust.AddCert(fixture.Certificate())
	for _, mode := range []string{"tls", "starttls", "untrusted", "downgrade", "rejected"} {
		t.Run(mode, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			email := Email{Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, Security: "starttls", User: "operator", Password: rand.Text(), From: "sender@example.test", To: "reader@example.test"}
			if mode == "tls" || mode == "untrusted" {
				email.Security = "tls"
			}
			roots := trust
			if mode == "untrusted" {
				roots = x509.NewCertPool()
			}
			result := make(chan bool, 1)
			go func() { result <- email.send(t.Context(), "Neosco Launcher · Backup failed", roots) }()
			conn, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(4 * time.Second))
			upgrade := func() {
				secure := tls.Server(conn, fixture.TLS.Clone())
				err := secure.Handshake()
				if (err == nil) == (mode == "untrusted") {
					t.Fatal("unexpected TLS result", err)
				}
				conn = secure
			}
			if email.Security == "tls" {
				upgrade()
			}
			if mode == "untrusted" {
				if <-result {
					t.Fatal("untrusted mail server accepted")
				}
				return
			}
			peer := textproto.NewConn(conn)
			exchange := func(prefix, reply string) {
				t.Helper()
				line, err := peer.ReadLine()
				if err != nil || !strings.HasPrefix(line, prefix) {
					t.Fatal("unexpected command", err)
				}
				if err = peer.PrintfLine("%s", reply); err != nil {
					t.Fatal(err)
				}
			}
			peer.PrintfLine("220 ready")
			if mode == "downgrade" {
				exchange("EHLO ", "250-localhost\r\n250 AUTH PLAIN")
				if _, err = peer.ReadLine(); err == nil || <-result {
					t.Fatal("insecure fallback")
				}
				return
			}
			if email.Security == "starttls" {
				exchange("EHLO ", "250-localhost\r\n250 STARTTLS")
				exchange("STARTTLS", "220 ready")
				upgrade()
				peer = textproto.NewConn(conn)
			}
			exchange("EHLO ", "250-localhost\r\n250 AUTH PLAIN")
			exchange("AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte("\x00"+email.User+"\x00"+email.Password)), "235 ok")
			exchange("MAIL FROM:<"+email.From+">", "250 ok")
			exchange("RCPT TO:<"+email.To+">", "250 ok")
			exchange("DATA", "354 send")
			letter, err := mail.ReadMessage(peer.DotReader())
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(quotedprintable.NewReader(letter.Body))
			if err != nil || string(body) != "Neosco Launcher · Backup failed\n" || letter.Header.Get("To") != email.To || strings.Contains(fmt.Sprint(letter.Header), email.Password) {
				t.Fatal("incorrect message", err)
			}
			if mode == "rejected" {
				peer.PrintfLine("554 refused")
				if <-result {
					t.Fatal("failed delivery reported success")
				}
				return
			}
			peer.PrintfLine("250 accepted")
			exchange("QUIT", "221 closing")
			if !<-result {
				t.Fatal("delivery failed")
			}
		})
	}
}
