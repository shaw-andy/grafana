package notifications

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	smtpmock "github.com/mocktools/go-smtp-mock/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gomail "gopkg.in/mail.v2"

	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/setting"
)

func TestBuildMail(t *testing.T) {
	cfg := setting.NewCfg()
	cfg.Smtp.ContentTypes = []string{"text/html", "text/plain"}
	cfg.Smtp.StaticHeaders = map[string]string{"Foo-Header": "foo_value", "From": "malicious_value"}

	sc, err := NewSmtpClient(cfg.Smtp)
	require.NoError(t, err)

	message := &Message{
		To:      []string{"to@address.com"},
		From:    "Mr. Foo <from@address.com>",
		Subject: "Some subject",
		Body: map[string]string{
			"text/html":  "Some HTML body",
			"text/plain": "Some plain text body",
		},
		ReplyTo: []string{"from@address.com"},
	}

	ctx := context.Background()

	t.Run("Can successfully build mail", func(t *testing.T) {
		email := sc.buildEmail(ctx, message)
		staticHeader := email.GetHeader("Foo-Header")[0]
		assert.Equal(t, staticHeader, "foo_value")

		buf := new(bytes.Buffer)
		_, err := email.WriteTo(buf)
		require.NoError(t, err)

		assert.Contains(t, buf.String(), "Foo-Header: foo_value")
		assert.Contains(t, buf.String(), "From: Mr. Foo <from@address.com>")
		assert.Regexp(t, "Message-ID: <.*@address.com>", buf.String())
		assert.Contains(t, buf.String(), "Some HTML body")
		assert.Contains(t, buf.String(), "Some plain text body")
		assert.Less(t, strings.Index(buf.String(), "Some plain text body"), strings.Index(buf.String(), "Some HTML body"))
	})

	t.Run("Skips trace headers when context has no span", func(t *testing.T) {
		cfg.Smtp.EnableTracing = true

		sc, err := NewSmtpClient(cfg.Smtp)
		require.NoError(t, err)

		email := sc.buildEmail(ctx, message)
		assert.Empty(t, email.GetHeader("traceparent"))
	})

	t.Run("Adds trace headers when context has span", func(t *testing.T) {
		cfg.Smtp.EnableTracing = true

		sc, err := NewSmtpClient(cfg.Smtp)
		require.NoError(t, err)

		tracer := tracing.InitializeTracerForTest()
		ctx, span := tracer.Start(ctx, "notifications.SmtpClient.SendContext")
		defer span.End()

		email := sc.buildEmail(ctx, message)
		assert.NotEmpty(t, email.GetHeader("traceparent"))
	})
}

func TestSmtpDialer(t *testing.T) {
	ctx := context.Background()

	t.Run("When SMTP hostname is invalid", func(t *testing.T) {
		cfg := createSmtpConfig()
		cfg.Smtp.Host = "invalid%hostname:123:456"
		client, err := ProvideSmtpService(cfg)
		require.NoError(t, err)
		message := &Message{
			To:          []string{"asdf@grafana.com"},
			SingleEmail: true,
			Subject:     "subject",
			Body: map[string]string{
				"text/html":  "body",
				"text/plain": "body",
			},
		}

		count, err := client.Send(ctx, message)

		require.Equal(t, 0, count)
		require.EqualError(t, err, "address invalid%hostname:123:456: too many colons in address")
	})

	t.Run("When SMTP port is invalid", func(t *testing.T) {
		cfg := createSmtpConfig()
		cfg.Smtp.Host = "invalid%hostname:123a"
		client, err := ProvideSmtpService(cfg)
		require.NoError(t, err)
		message := &Message{
			To:          []string{"asdf@grafana.com"},
			SingleEmail: true,
			Subject:     "subject",
			Body: map[string]string{
				"text/html":  "body",
				"text/plain": "body",
			},
		}

		count, err := client.Send(ctx, message)

		require.Equal(t, 0, count)
		require.EqualError(t, err, "strconv.Atoi: parsing \"123a\": invalid syntax")
	})

	t.Run("When TLS certificate does not exist", func(t *testing.T) {
		cfg := createSmtpConfig()
		cfg.Smtp.Host = "localhost:1234"
		cfg.Smtp.CertFile = "/var/certs/does-not-exist.pem"
		client, err := ProvideSmtpService(cfg)
		require.NoError(t, err)
		message := &Message{
			To:          []string{"asdf@grafana.com"},
			SingleEmail: true,
			Subject:     "subject",
			Body: map[string]string{
				"text/html":  "body",
				"text/plain": "body",
			},
		}

		count, err := client.Send(ctx, message)

		require.Equal(t, 0, count)
		require.EqualError(t, err, "could not load cert or key file: open /var/certs/does-not-exist.pem: no such file or directory")
	})
}

func TestGetStartTLSPolicy(t *testing.T) {
	testCases := map[string]gomail.StartTLSPolicy{
		"":                      gomail.MandatoryStartTLS,
		"MandatoryStartTLS":     gomail.MandatoryStartTLS,
		"OpportunisticStartTLS": gomail.OpportunisticStartTLS,
		"NoStartTLS":            gomail.NoStartTLS,
		"mandatorystarttls":     gomail.MandatoryStartTLS,
	}

	for policy, expected := range testCases {
		assert.Equal(t, expected, getStartTLSPolicy(policy), "policy %q", policy)
	}
}

func TestSmtpSendStartTLSPolicy(t *testing.T) {
	message := &Message{
		From:    "from@example.com",
		To:      []string{"rcpt@example.com"},
		Subject: "subject",
		Body:    map[string]string{"text/plain": "hello world"},
	}

	newClient := func(t *testing.T, host, policy string) *SmtpClient {
		cfg := createSmtpConfig()
		cfg.Smtp.Host = host
		cfg.Smtp.User = "smtp-user"
		cfg.Smtp.Password = "placeholder-password"
		cfg.Smtp.StartTLSPolicy = policy
		client, err := NewSmtpClient(cfg.Smtp)
		require.NoError(t, err)
		return client
	}

	for _, policy := range []string{"", "MandatoryStartTLS", "unknown"} {
		t.Run(fmt.Sprintf("policy %q aborts before credentials or message when STARTTLS is not offered", policy), func(t *testing.T) {
			host, received := startPlaintextSMTPServer(t)

			count, err := newClient(t, host, policy).Send(context.Background(), message)
			require.Equal(t, 0, count)
			var startTLSErr gomail.StartTLSUnsupportedError
			require.ErrorAs(t, err, &startTLSErr)

			sent := received()
			require.Contains(t, sent, "EHLO")
			require.NotContains(t, sent, "AUTH")
			require.NotContains(t, sent, "MAIL FROM")
			require.NotContains(t, sent, "hello world")
		})
	}

	t.Run("NoStartTLS sends without encryption when explicitly configured", func(t *testing.T) {
		host, received := startPlaintextSMTPServer(t)

		count, err := newClient(t, host, "NoStartTLS").Send(context.Background(), message)
		require.NoError(t, err)
		require.Equal(t, 1, count)

		sent := received()
		require.Contains(t, sent, "AUTH LOGIN")
		require.Contains(t, sent, "MAIL FROM")
		require.Contains(t, sent, "hello world")
	})
}

// startPlaintextSMTPServer starts an SMTP server that does not offer STARTTLS, advertises
// AUTH LOGIN, and records every line it receives.
func startPlaintextSMTPServer(t *testing.T) (string, func() string) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	var received strings.Builder
	record := func(line string) {
		mu.Lock()
		defer mu.Unlock()
		received.WriteString(line)
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			servePlaintextSMTP(conn, record)
		}
	}()

	return ln.Addr().String(), func() string {
		mu.Lock()
		defer mu.Unlock()
		return received.String()
	}
}

func servePlaintextSMTP(conn net.Conn, record func(string)) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	reply := func(line string) { _, _ = io.WriteString(conn, line+"\r\n") }
	reader := bufio.NewReader(conn)
	inData, authPrompts := false, 0

	reply("220 smtp.example.com ESMTP")
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		record(line)

		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case inData:
			if cmd == "." {
				inData = false
				reply("250 OK")
			}
		case authPrompts > 0:
			authPrompts--
			if authPrompts > 0 {
				reply("334 UGFzc3dvcmQ6")
			} else {
				reply("235 Authentication succeeded")
			}
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			reply("250-smtp.example.com")
			reply("250 AUTH LOGIN")
		case cmd == "AUTH LOGIN":
			authPrompts = 2
			reply("334 VXNlcm5hbWU6")
		case cmd == "DATA":
			inData = true
			reply("354 Start mail input")
		case cmd == "QUIT":
			reply("221 Bye")
			return
		default:
			reply("250 OK")
		}
	}
}

func TestSmtpSend(t *testing.T) {
	srv := smtpmock.New(smtpmock.ConfigurationAttr{
		MultipleRcptto: true,
		HostAddress:    "127.0.0.1",
	})
	require.NoError(t, srv.Start())
	defer func() { _ = srv.Stop() }()

	cfg := createSmtpConfig()
	cfg.Smtp.Host = fmt.Sprintf("127.0.0.1:%d", srv.PortNumber())
	cfg.Smtp.EnableTracing = true
	cfg.Smtp.StartTLSPolicy = "NoStartTLS"

	client, err := NewSmtpClient(cfg.Smtp)
	require.NoError(t, err)

	ctx := context.Background()

	t.Run("single message sends", func(t *testing.T) {
		tracer := tracing.InitializeTracerForTest()
		ctx, span := tracer.Start(ctx, "notifications.SmtpClient.SendContext")
		defer span.End()

		message := &Message{
			From:    "from@example.com",
			To:      []string{"rcpt@example.com"},
			Subject: "subject",
			Body:    map[string]string{"text/plain": "hello world"},
		}

		count, err := client.Send(ctx, message)
		require.NoError(t, err)
		require.Equal(t, 1, count)

		messages, err := srv.WaitForMessagesAndPurge(1, 5*time.Second)
		require.NoError(t, err)
		require.Len(t, messages, 1)
		sentMsg := messages[0]

		// read the headers
		r := bufio.NewReader(strings.NewReader(sentMsg.MsgRequest()))
		mimeReader := textproto.NewReader(r)
		hdr, err := mimeReader.ReadMIMEHeader()
		require.NoError(t, err)

		// make sure the trace is propagated
		traceId := span.SpanContext().TraceID().String()
		hasPrefix := strings.HasPrefix(hdr.Get("traceparent"), "00-"+traceId+"-")
		require.True(t, hasPrefix)

		// one of the lines should be the body we expect!
		found := false
		for {
			line, err := mimeReader.ReadLine()
			if errors.Is(err, io.EOF) {
				break
			}
			require.NoError(t, err)

			t.Logf("line: %q", line)
			if strings.Contains(line, "hello world") {
				found = true
				break
			}
		}

		require.True(t, found)
	})

	t.Run("multiple recipients, single message", func(t *testing.T) {
		tracer := tracing.InitializeTracerForTest()
		ctx, span := tracer.Start(ctx, "notifications.SmtpClient.SendContext")
		defer span.End()

		message := &Message{
			From:    "from@example.com",
			To:      []string{"rcpt1@example.com", "rcpt2@example.com", "rcpt3@example.com"},
			Subject: "subject",
			Body:    map[string]string{"text/plain": "hello world"},
		}

		count, err := client.Send(ctx, message)
		require.NoError(t, err)
		require.Equal(t, 1, count)

		messages, err := srv.WaitForMessagesAndPurge(1, 5*time.Second)
		require.NoError(t, err)
		require.Len(t, messages, 1)
		sentMsg := messages[0]

		rcpts := sentMsg.RcpttoRequestResponse()
		require.EqualValues(t, [][]string{
			{"RCPT TO:<rcpt1@example.com>", "250 Received"},
			{"RCPT TO:<rcpt2@example.com>", "250 Received"},
			{"RCPT TO:<rcpt3@example.com>", "250 Received"},
		}, rcpts)

		// read the headers
		r := bufio.NewReader(strings.NewReader(sentMsg.MsgRequest()))
		mimeReader := textproto.NewReader(r)
		hdr, err := mimeReader.ReadMIMEHeader()
		require.NoError(t, err)

		// make sure the trace is propagated
		traceId := span.SpanContext().TraceID().String()
		hasPrefix := strings.HasPrefix(hdr.Get("traceparent"), "00-"+traceId+"-")
		require.True(t, hasPrefix)

		// one of the lines should be the body we expect!
		found := false
		for {
			line, err := mimeReader.ReadLine()
			if errors.Is(err, io.EOF) {
				break
			}
			require.NoError(t, err)

			t.Logf("line: %q", line)
			if strings.Contains(line, "hello world") {
				found = true
				break
			}
		}

		require.True(t, found)
	})

	t.Run("multiple recipients, multiple messages", func(t *testing.T) {
		tracer := tracing.InitializeTracerForTest()
		ctx, span := tracer.Start(ctx, "notifications.SmtpClient.SendContext")
		defer span.End()

		msgs := []*Message{
			{From: "from@example.com", To: []string{"rcpt1@example.com"},
				Subject: "subject", Body: map[string]string{"text/plain": "hello world"}},
			{From: "from@example.com", To: []string{"rcpt2@example.com"},
				Subject: "subject", Body: map[string]string{"text/plain": "hello world"}},
			{From: "from@example.com", To: []string{"rcpt3@example.com"},
				Subject: "subject", Body: map[string]string{"text/plain": "hello world"}},
		}

		count, err := client.Send(ctx, msgs...)
		require.NoError(t, err)
		assert.Equal(t, 3, count)

		messages, err := srv.WaitForMessagesAndPurge(3, 5*time.Second)
		require.NoError(t, err)
		assert.Len(t, messages, 3)

		// sort for test consistency
		sort.Slice(messages, func(i, j int) bool {
			return messages[i].RcpttoRequestResponse()[0][0] < messages[j].RcpttoRequestResponse()[0][0]
		})

		for i, sentMsg := range messages {
			rcpts := sentMsg.RcpttoRequestResponse()
			assert.EqualValues(t, [][]string{
				{fmt.Sprintf("RCPT TO:<rcpt%d@example.com>", i+1), "250 Received"},
			}, rcpts)

			// read the headers
			r := bufio.NewReader(strings.NewReader(sentMsg.MsgRequest()))
			mimeReader := textproto.NewReader(r)
			hdr, err := mimeReader.ReadMIMEHeader()
			require.NoError(t, err)

			// make sure the trace is propagated
			traceId := span.SpanContext().TraceID().String()
			hasPrefix := strings.HasPrefix(hdr.Get("traceparent"), "00-"+traceId+"-")
			assert.True(t, hasPrefix)

			// one of the lines should be the body we expect!
			found := false
			for {
				line, err := mimeReader.ReadLine()
				if errors.Is(err, io.EOF) {
					break
				}
				require.NoError(t, err)

				t.Logf("line: %q", line)
				if strings.Contains(line, "hello world") {
					found = true
					break
				}
			}

			assert.True(t, found)
		}
	})
}

func TestSmtpSendPartialFailure(t *testing.T) {
	srv := smtpmock.New(smtpmock.ConfigurationAttr{
		HostAddress:               "127.0.0.1",
		BlacklistedRcpttoEmails:   []string{"rejected@example.com"},
		MsgRcpttoBlacklistedEmail: "550 5.1.1 User unknown",
	})
	require.NoError(t, srv.Start())
	defer func() { _ = srv.Stop() }()

	cfg := createSmtpConfig()
	cfg.Smtp.Host = fmt.Sprintf("127.0.0.1:%d", srv.PortNumber())
	cfg.Smtp.StartTLSPolicy = "NoStartTLS"

	client, err := NewSmtpClient(cfg.Smtp)
	require.NoError(t, err)

	ctx := context.Background()

	t.Run("rejected recipient does not block the remaining messages", func(t *testing.T) {
		msgs := []*Message{
			{From: "from@example.com", To: []string{"rcpt1@example.com"},
				Subject: "subject", Body: map[string]string{"text/plain": "hello world"}},
			{From: "from@example.com", To: []string{"rejected@example.com"},
				Subject: "subject", Body: map[string]string{"text/plain": "hello world"}},
			{From: "from@example.com", To: []string{"rcpt3@example.com"},
				Subject: "subject", Body: map[string]string{"text/plain": "hello world"}},
		}

		count, err := client.Send(ctx, msgs...)
		require.Equal(t, 2, count)
		require.ErrorContains(t, err, "5.1.1 User unknown")

		// every SMTP session is recorded, but only the two accepted
		// recipients have consistent (fully delivered) messages
		messages, err := srv.WaitForMessagesAndPurge(3, 5*time.Second)
		require.NoError(t, err)

		var delivered []string
		for _, sentMsg := range messages {
			if sentMsg.IsConsistent() {
				delivered = append(delivered, sentMsg.RcpttoRequestResponse()[0][0])
			}
		}
		sort.Strings(delivered)
		require.Equal(t, []string{
			"RCPT TO:<rcpt1@example.com>",
			"RCPT TO:<rcpt3@example.com>",
		}, delivered)
	})
}
