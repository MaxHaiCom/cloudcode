package engine

import (
	"encoding/json"
	"errors"
	"io"
)

// WriteGateIdentity serializes only the loopback client's temporary identity.
// It does not expose the upstream identity or the listener's private key.
func (i *Identity) WriteGateIdentity(dst io.Writer) error {
	if i == nil || dst == nil {
		return errors.New("missing private identity or destination")
	}
	return json.NewEncoder(dst).Encode(struct{ ServerName, Certificate, Username, Password string }{
		i.name, string(i.certificate), i.username, i.password,
	})
}
