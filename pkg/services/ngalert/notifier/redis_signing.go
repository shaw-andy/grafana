package notifier

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

const (
	redisSignatureVersion byte = 1
	// The signature travels as a trailing protobuf field on the clusterpb
	// message so that the payload stays decodable as a Part or FullState. The
	// field number must not collide with a field of those messages.
	redisSignatureField      protowire.Number = 4096
	redisSignatureKeyContext                  = "grafana-unified-alerting-ha-redis-message-v1"
	redisSignatureSize                        = 1 + 8 + sha256.Size
	// Messages outside this window are rejected to limit replays of captured
	// peer messages. Peers are expected to have synchronized clocks.
	redisSignatureMaxSkew = time.Minute
)

var (
	errRedisMessageMalformed = errors.New("malformed cluster message")
	errRedisMessageUnsigned  = errors.New("cluster message is not signed")
	errRedisMessageVersion   = errors.New("unsupported cluster message signature version")
	errRedisMessageSignature = errors.New("invalid cluster message signature")
	errRedisMessageExpired   = errors.New("cluster message timestamp outside of the accepted window")
)

// redisMessageSigner authenticates messages exchanged between peers over Redis
// pub/sub. Any client able to publish on the Redis server reaches the
// subscribers, so only messages carrying a valid MAC from a peer that shares
// the same secrets are accepted.
type redisMessageSigner struct {
	key []byte
	now func() time.Time
}

// newRedisMessageSigner derives the MAC key from secrets that every peer of the
// cluster must share: Grafana's secret key and the Redis password. Neither is
// stored in Redis, so being able to publish is not enough to sign a message.
func newRedisMessageSigner(secretKey, redisPassword string) *redisMessageSigner {
	mac := hmac.New(sha256.New, []byte(secretKey))
	mac.Write([]byte(redisSignatureKeyContext))
	mac.Write([]byte{0})
	mac.Write([]byte(redisPassword))
	return &redisMessageSigner{
		key: mac.Sum(nil),
		now: time.Now,
	}
}

func (s *redisMessageSigner) mac(channel string, ts []byte, body []byte) []byte {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte{redisSignatureVersion})
	mac.Write(protowire.AppendBytes(nil, []byte(channel)))
	mac.Write(ts)
	mac.Write(body)
	return mac.Sum(nil)
}

// sign appends to the encoded clusterpb message a signature bound to the Redis
// channel it is published on.
func (s *redisMessageSigner) sign(channel string, body []byte) []byte {
	sig := make([]byte, 9, redisSignatureSize)
	sig[0] = redisSignatureVersion
	binary.BigEndian.PutUint64(sig[1:9], uint64(s.now().UnixNano()))
	sig = append(sig, s.mac(channel, sig[1:9], body)...)

	out := make([]byte, 0, len(body)+redisSignatureSize+8)
	out = append(out, body...)
	out = protowire.AppendTag(out, redisSignatureField, protowire.BytesType)
	return protowire.AppendBytes(out, sig)
}

// verify checks the signature of a message received on channel and returns the
// encoded clusterpb message it covers. The signature must be the last field.
func (s *redisMessageSigner) verify(channel string, msg []byte) ([]byte, error) {
	body, sig, err := splitRedisSignature(msg)
	if err != nil {
		return nil, err
	}
	if len(sig) != redisSignatureSize {
		return nil, errRedisMessageMalformed
	}
	if sig[0] != redisSignatureVersion {
		return nil, errRedisMessageVersion
	}
	ts := sig[1:9]
	if !hmac.Equal(sig[9:], s.mac(channel, ts, body)) {
		return nil, errRedisMessageSignature
	}
	sentAt := time.Unix(0, int64(binary.BigEndian.Uint64(ts)))
	now := s.now()
	if sentAt.Before(now.Add(-redisSignatureMaxSkew)) || sentAt.After(now.Add(redisSignatureMaxSkew)) {
		return nil, errRedisMessageExpired
	}
	return body, nil
}

func splitRedisSignature(msg []byte) (body []byte, sig []byte, err error) {
	off := 0
	for off < len(msg) {
		num, typ, n := protowire.ConsumeTag(msg[off:])
		if n < 0 {
			return nil, nil, errRedisMessageMalformed
		}
		if num == redisSignatureField {
			if typ != protowire.BytesType {
				return nil, nil, errRedisMessageMalformed
			}
			v, m := protowire.ConsumeBytes(msg[off+n:])
			if m < 0 || off+n+m != len(msg) {
				return nil, nil, errRedisMessageMalformed
			}
			return msg[:off], v, nil
		}
		m := protowire.ConsumeFieldValue(num, typ, msg[off+n:])
		if m < 0 {
			return nil, nil, errRedisMessageMalformed
		}
		off += n + m
	}
	return nil, nil, errRedisMessageUnsigned
}
