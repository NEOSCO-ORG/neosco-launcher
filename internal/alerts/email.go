package alerts

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Mail settings are stored together in the encrypted destination record.
type Email struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Security string `json:"security"`
	User     string `json:"user"`
	Password string `json:"password"`
	From     string `json:"from"`
	To       string `json:"to"`
}

var dnsLabel = regexp.MustCompile(`(?i)^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func mailbox(s string) bool {
	if len(s) > 254 || strings.ContainsAny(s, "\r\n\x00") {
		return false
	}
	for _, c := range s {
		if c < 33 || c > 126 {
			return false
		}
	}
	addr, err := mail.ParseAddress(s)
	return err == nil && addr.Name == "" && addr.Address == s
}

func (m Email) valid() bool {
	if m.Port < 1 || m.Port > 65535 || len(m.Host) > 253 || m.Security != "tls" && m.Security != "starttls" {
		return false
	}
	if net.ParseIP(m.Host) == nil {
		for _, label := range strings.Split(m.Host, ".") {
			if !dnsLabel.MatchString(label) {
				return false
			}
		}
	}
	return m.User != "" && m.Password != "" && !strings.ContainsAny(m.User+m.Password, "\x00\r\n") && mailbox(m.From) && mailbox(m.To)
}

func (m Email) send(ctx context.Context, body string, roots *x509.CertPool) bool {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	address := net.JoinHostPort(m.Host, strconv.Itoa(m.Port))
	raw, err := new(net.Dialer).DialContext(ctx, "tcp", address)
	if err != nil {
		return false
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if raw.SetDeadline(deadline) != nil {
		return false
	}
	cfg := &tls.Config{ServerName: m.Host, MinVersion: tls.VersionTLS12, RootCAs: roots}
	conn := raw
	if m.Security == "tls" {
		secure := tls.Client(raw, cfg)
		if secure.HandshakeContext(ctx) != nil {
			return false
		}
		conn = secure
	}
	client, err := smtp.NewClient(conn, m.Host)
	if err != nil {
		return false
	}
	defer client.Close()
	if m.Security == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok || client.StartTLS(cfg) != nil {
			return false
		}
	}
	if ok, methods := client.Extension("AUTH"); !ok || !strings.Contains(" "+methods+" ", " PLAIN ") {
		return false
	}
	if client.Auth(smtp.PlainAuth("", m.User, m.Password, m.Host)) != nil || client.Mail(m.From) != nil || client.Rcpt(m.To) != nil {
		return false
	}
	data, err := client.Data()
	if err != nil {
		return false
	}
	_, domain, _ := strings.Cut(m.From, "@")
	_, err = fmt.Fprintf(data, "Date: %s\r\nMessage-ID: <%s@%s>\r\nFrom: %s\r\nTo: %s\r\nSubject: Neosco Launcher notification\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", time.Now().UTC().Format(time.RFC1123Z), rand.Text(), domain, m.From, m.To)
	if err != nil {
		return false
	}
	writer := quotedprintable.NewWriter(data)
	if _, err = writer.Write([]byte(body)); err != nil || writer.Close() != nil || data.Close() != nil {
		return false
	}
	// Once DATA has been accepted, a lost QUIT reply must not trigger a duplicate.
	client.Quit()
	return true
}
