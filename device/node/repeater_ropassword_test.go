package node

import (
	"crypto/ed25519"
	"testing"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/transport"
)

func newROTestRepeater(t *testing.T, maxClients int) (*RepeaterNode, *captureTransport) {
	t.Helper()
	kp, _ := crypto.GenerateKeyPair()
	n, err := NewRepeater(RepeaterConfig{
		PrivateKey:       ed25519.PrivateKey(kp.PrivateKey),
		AdminPassword:    "adminpw",
		GuestPassword:    "guestpw",
		ReadOnlyPassword: "ropw",
		MaxClients:       maxClients,
	})
	if err != nil {
		t.Fatal(err)
	}
	ct := &captureTransport{}
	n.base.Router.AddTransport(ct, transport.PacketSourceMQTT)
	return n, ct
}

// loginPerms logs client in and returns the role byte of the login response,
// or -1 if none was sent.
func loginPerms(t *testing.T, n *RepeaterNode, ct *captureTransport, client *crypto.KeyPair, ts uint32, pw string) int {
	t.Helper()
	before := countResponses(ct)
	n.base.processPacket(buildRepeaterLogin(t, n, client, ts, pw), transport.PacketSourceMQTT)
	if countResponses(ct) == before {
		return -1
	}
	return int(decryptRepeaterResponse(t, n, client, lastResponse(ct))[7])
}

func TestRepeaterLogin_ReadOnlyPassword(t *testing.T) {
	n, ct := newROTestRepeater(t, 0)
	client, _ := crypto.GenerateKeyPair()

	if got := loginPerms(t, n, ct, client, 100, "ropw"); got != codec.PermACLReadOnly {
		t.Fatalf("login response perms = %d, want read-only", got)
	}
	c := n.acl.GetClient(clientID(client))
	if c == nil || c.Role() != codec.PermACLReadOnly || !c.Shared {
		t.Errorf("client = %+v, want a shared read-only entry", c)
	}
}

// A shared password must not demote a saved admin, which firmware did before v1.19.
func TestRepeaterLogin_SharedPasswordKeepsSavedRole(t *testing.T) {
	n, ct := newROTestRepeater(t, 0)
	client, _ := crypto.GenerateKeyPair()
	loginPerms(t, n, ct, client, 100, "adminpw")

	if got := loginPerms(t, n, ct, client, 200, "guestpw"); got != codec.PermACLAdmin {
		t.Errorf("login response perms = %d, want admin kept", got)
	}
	if c := n.acl.GetClient(clientID(client)); !c.IsAdmin() || c.Shared {
		t.Errorf("client = %+v, want a saved admin", c)
	}
}

// Once setperm saves a client, it is no longer a shared login.
func TestRepeaterSetPerm_ClearsShared(t *testing.T) {
	n, ct := newROTestRepeater(t, 0)
	client, _ := crypto.GenerateKeyPair()
	loginPerms(t, n, ct, client, 100, "ropw")

	id := clientID(client)
	if got := n.cli.Execute("setperm " + id.String() + " 2"); got != "OK" {
		t.Fatalf("setperm = %q", got)
	}
	if c := n.acl.GetClient(id); c.Shared || c.Role() != codec.PermACLReadWrite {
		t.Errorf("client = %+v, want saved read-write", c)
	}
	if got := loginPerms(t, n, ct, client, 200, "ropw"); got != codec.PermACLReadWrite {
		t.Errorf("login response perms = %d, want read-write kept", got)
	}
}

func TestRepeaterLogin_SharedRefusedWhenACLSaved(t *testing.T) {
	n, ct := newROTestRepeater(t, 2)
	admin, _ := crypto.GenerateKeyPair()
	loginPerms(t, n, ct, admin, 100, "adminpw")
	saved, _ := crypto.GenerateKeyPair()
	savedID := clientID(saved)
	if got := n.cli.Execute("setperm " + savedID.String() + " 2"); got != "OK" {
		t.Fatalf("setperm = %q", got)
	}

	ro, _ := crypto.GenerateKeyPair()
	if got := loginPerms(t, n, ct, ro, 100, "ropw"); got != -1 {
		t.Errorf("read-only login into a full ACL got perms %d, want refused", got)
	}
	if n.acl.GetClient(savedID) == nil {
		t.Error("a shared login evicted a saved entry")
	}
}

func TestRepeaterCLI_PasswordsMustDiffer(t *testing.T) {
	n, _ := newROTestRepeater(t, 0)
	tests := []struct {
		cmd  string
		want string
	}{
		{"set ro.password adminpw", "Error, must differ from admin and guest passwords"},
		{"set ro.password guestpw", "Error, must differ from admin and guest passwords"},
		{"set guest.password ropw", "Error, must differ from admin and ro passwords"},
		{"set guest.password adminpw", "Error, must differ from admin and ro passwords"},
		{"password ropw", "Error, must differ from guest and ro passwords"},
		{"password guestpw", "Error, must differ from guest and ro passwords"},
		{"set ro.password newro", "OK"},
		{"get ro.password", "> newro"},
		{"set ro.password", "OK"},
		{"get ro.password", "> "},
		{"set guest.password", "OK"}, // clears it, as firmware's "set guest.password " does
		{"get guest.password", "> "},
	}
	for _, tt := range tests {
		if got := n.cli.Execute(tt.cmd); got != tt.want {
			t.Errorf("%q = %q, want %q", tt.cmd, got, tt.want)
		}
	}
	if n.auth.AdminPassword != "adminpw" {
		t.Errorf("admin password changed by rejected commands: %+v", n.auth)
	}
}
