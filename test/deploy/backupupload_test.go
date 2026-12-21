// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"strings"
	"testing"

	"innsegl.dev/innsegl/test/deploy/deploytest"
)

// OPS-231 (PROPOSED for doc 07's TC-OPS; ADR-0095).
//
// MEASURED on a deployment host 2026-12-21: with a bucket configured, a
// backup verified and its encrypted copy was recorded as failed, "Could not
// connect to the endpoint URL". innsegl-backup is on two networks and both
// are internal, so nothing it runs can reach a bucket outside the host. The
// test that proved the upload ran the script and the bucket in one closed
// network; it never read the service's networks.
//
// Three services, each with one job:
//
//   - innsegl-backup reads the ledger and keeps no route out. It writes
//     encrypted files into an outbox.
//   - innsegl-backup-upload reads the outbox, read-only, and has nothing
//     else of the deployment. Its one network is internal.
//   - innsegl-backup-egress is the uploader's one neighbour and the only
//     member of the one network that reaches out. It holds no volume.
func TestOPS231TheBackupHasNoRouteOutAndTheUploaderHasNothingElse(t *testing.T) {
	doc := deploytest.ComposeRender(t, nil, deploytest.CoreBase)
	const (
		backupName = "innsegl-backup"
		uploadName = "innsegl-backup-upload"
		egressName = "innsegl-backup-egress"
	)
	backup, ok := doc.Services[backupName]
	if !ok {
		t.Fatal("no innsegl-backup service")
	}
	for name := range backup.Networks {
		if !doc.Networks[name].Internal {
			t.Errorf("%s is on %s, which is not internal: the service that reads the ledger has a route out", backupName, name)
		}
	}
	up, ok := doc.Services[uploadName]
	if !ok {
		t.Fatal("no innsegl-backup-upload service: nothing can carry the encrypted copy out")
	}
	gate, ok := doc.Services[egressName]
	if !ok {
		t.Fatal("no innsegl-backup-egress service: the uploader has no gate to go out through")
	}

	members := func(network string) []string {
		var out []string
		for svc, s := range doc.Services {
			if _, on := s.Networks[network]; on {
				out = append(out, svc)
			}
		}
		return out
	}

	// The uploader: one network, internal, shared with the gate only.
	if len(up.Networks) != 1 {
		t.Fatalf("%s is on %d networks, want exactly one", uploadName, len(up.Networks))
	}
	var closed string
	for name := range up.Networks {
		closed = name
	}
	if !doc.Networks[closed].Internal {
		t.Errorf("%s's network %s is not internal: it has a route out of its own", uploadName, closed)
	}
	if got := members(closed); len(got) != 2 {
		t.Errorf("%s has members %v, want %s and %s only", closed, got, uploadName, egressName)
	}
	if _, on := gate.Networks[closed]; !on {
		t.Errorf("%s is not on %s: the uploader cannot reach its gate", egressName, closed)
	}

	// The gate: the uploader's network and one that reaches out, alone.
	if len(gate.Networks) != 2 {
		t.Fatalf("%s is on %d networks, want exactly two", egressName, len(gate.Networks))
	}
	for name := range gate.Networks {
		if name == closed {
			continue
		}
		if doc.Networks[name].Internal {
			t.Errorf("%s's second network %s is internal: nothing reaches the bucket", egressName, name)
		}
		if got := members(name); len(got) != 1 {
			t.Errorf("%s has members %v, want %s only", name, got, egressName)
		}
	}
	for _, v := range gate.Volumes {
		if v.Type == "bind" && strings.HasSuffix(v.Source, "/scripts/backup-egress.sh") && v.ReadOnly {
			continue
		}
		if v.Type == "tmpfs" {
			continue
		}
		t.Errorf("%s mounts %s %s at %s; it may mount its script only", egressName, v.Type, v.Source, v.Target)
	}

	// What the uploader can read and write: the outbox read-only, its own
	// state, its script. No dump, no credential volume, no host folder.
	outbox, state := "", ""
	for _, v := range up.Volumes {
		switch {
		case v.Type == "volume" && v.Target == "/outbox":
			outbox = v.Source
			if !v.ReadOnly {
				t.Errorf("%s mounts the outbox read-write; it only reads it", uploadName)
			}
		case v.Type == "volume" && v.Target == "/upload-state":
			state = v.Source
		case v.Type == "bind" && strings.HasSuffix(v.Source, "/scripts/backup-upload.sh") && v.ReadOnly:
		case v.Type == "tmpfs":
		default:
			t.Errorf("%s mounts %s %s at %s; it may mount the outbox, its state and its script only", uploadName, v.Type, v.Source, v.Target)
		}
	}
	if outbox == "" || state == "" {
		t.Fatalf("%s mounts outbox %q and state %q; it needs both", uploadName, outbox, state)
	}
	queues, readsState := false, false
	for _, v := range backup.Volumes {
		if v.Type == "volume" && v.Source == outbox && v.Target == "/outbox" && !v.ReadOnly {
			queues = true
		}
		if v.Type == "volume" && v.Source == state {
			readsState = true
			if !v.ReadOnly {
				t.Errorf("%s mounts the uploader's state read-write; it only reads it", backupName)
			}
		}
	}
	if !queues {
		t.Errorf("%s does not mount the outbox %s read-write at /outbox: nothing would be queued", backupName, outbox)
	}
	if !readsState {
		t.Errorf("%s does not mount the uploader's state %s: what was put would never leave the outbox", backupName, state)
	}
	for svc, s := range doc.Services {
		if svc == backupName || svc == uploadName {
			continue
		}
		for _, v := range s.Volumes {
			if v.Source == outbox || v.Source == state {
				t.Errorf("%s mounts %s, which is the backup's and the uploader's only", svc, v.Source)
			}
		}
	}

	for name, s := range map[string]struct {
		user     string
		readOnly bool
		image    string
	}{
		uploadName: {up.User, up.ReadOnly, up.Image},
		egressName: {gate.User, gate.ReadOnly, gate.Image},
	} {
		if s.user != "1000:1000" {
			t.Errorf("%s runs as %q, want 1000:1000", name, s.user)
		}
		if !s.readOnly {
			t.Errorf("%s has a writable root filesystem", name)
		}
		if s.image != backup.Image {
			t.Errorf("%s runs %s, want the backup's image %s", name, s.image, backup.Image)
		}
	}
	for key := range up.Environment {
		if strings.Contains(key, "PASSWORD") || strings.HasPrefix(key, "PG") || strings.Contains(key, "RECIPIENT") {
			t.Errorf("%s is given %s; it needs the bucket's address and nothing of the ledger", uploadName, key)
		}
	}
	for _, key := range []string{"HTTPS_PROXY", "HTTP_PROXY"} {
		if v := up.Environment[key]; v == nil || !strings.Contains(*v, egressName+":") {
			t.Errorf("%s's %s does not name the gate", uploadName, key)
		}
	}
	if v := backup.Environment["INNSEGL_BACKUP_REMOTE_OUTBOX"]; v == nil || *v != "/outbox" {
		t.Errorf("%s is not told its outbox is /outbox", backupName)
	}
	if backup.Environment["HTTPS_PROXY"] != nil || backup.Environment["HTTP_PROXY"] != nil {
		t.Errorf("%s is given a proxy: it must have no way out", backupName)
	}
}
