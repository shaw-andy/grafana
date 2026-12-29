package models

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReceiverScopeProvider_GetResourceIDFromUID(t *testing.T) {
	p := ScopeReceiversProvider

	t.Run("short uids are used as is", func(t *testing.T) {
		for _, uid := range []string{"-", "c2xhY2sgcmVjZWl2ZXI", strings.Repeat("Z", 40), strings.Repeat("0", 39)} {
			assert.Equal(t, uid, p.GetResourceIDFromUID(uid))
		}
	})

	t.Run("long uids are shortened to 40 characters", func(t *testing.T) {
		uid := NameToUid("organization-contact-point-target-name")
		require.Greater(t, len(uid), 40)
		id := p.GetResourceIDFromUID(uid)
		assert.Len(t, id, 40)
		assert.Equal(t, id, p.GetResourceIDFromUID(uid))
	})

	t.Run("uid equal to a shortened uid gets a different resource id", func(t *testing.T) {
		longUID := NameToUid("organization-contact-point-target-name")
		shortened := p.GetResourceIDFromUID(longUID)

		for _, uid := range []string{shortened, strings.ToUpper(shortened)} {
			id := p.GetResourceIDFromUID(uid)
			assert.Len(t, id, 40)
			assert.False(t, strings.EqualFold(shortened, id))
			assert.NotEqual(t, p.GetResourceScopeUID(longUID), p.GetResourceScopeUID(uid))
		}
	})
}
