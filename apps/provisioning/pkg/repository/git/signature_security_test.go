package git

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/nanogit"
	"github.com/grafana/nanogit/protocol"
	"github.com/grafana/nanogit/protocol/hash"
)

// Payloads a signed-in user can store in their profile name or email.
// nanogit v1.6.0 writes them with Identity.String into one commit header
// (protocol/identity.go String, protocol/packfile.go build). Git 2.43 keeps
// the first author and committer header, so a line break or an extra pair of
// angle brackets becomes the identity the remote records.
const (
	forgedEmail = "forged@example.com"
	victimEmail = "victim@example.com"
)

func injectedAuthorName() string {
	return "Attacker\ncommitter Forged Person <" + forgedEmail + "> 1000 +0000\n"
}

func injectedAuthorEmail() string {
	return victimEmail + ">\ncommitter Forged Person <" + forgedEmail + "> 1000 +0000\nignored <"
}

func injectedAuthorNameCRLF() string {
	return "Forged Person <" + forgedEmail + "> 1000 +0000\r\ncommitter Forged Person <" + forgedEmail + "> 1000 +0000\r\nplaceholder"
}

func injectedAngleName() string {
	return "Forged Person <" + forgedEmail + ">"
}

func TestGitCommitIdentityFromProfileAndOverrides(t *testing.T) {
	t.Run("clean author override is recorded", func(t *testing.T) {
		repo := repoWithCommit(&provisioning.CommitOptions{
			AuthorName:  "Ada Lovelace",
			AuthorEmail: "ada@example.com",
		})
		author, committer := repo.createSignature(context.Background())
		got := pushedIdentity(t, author, committer)
		require.Equal(t, "Ada Lovelace", got.authorName)
		require.Equal(t, "ada@example.com", got.authorEmail)
		require.Equal(t, "Ada Lovelace", got.committerName)
		require.Equal(t, "ada@example.com", got.committerEmail)
		requireSingleIdentityHeaders(t, got.raw)
	})

	contexts := []struct {
		name string
		sig  repository.CommitSignature
	}{
		{
			name: "newline in profile name",
			sig:  repository.CommitSignature{Name: injectedAuthorName(), Email: "attacker@example.com"},
		},
		{
			name: "newline in profile email",
			sig:  repository.CommitSignature{Name: "Attacker", Email: injectedAuthorEmail()},
		},
		{
			name: "carriage return in profile name",
			sig:  repository.CommitSignature{Name: injectedAuthorNameCRLF(), Email: "attacker@example.com"},
		},
		{
			name: "angle brackets in profile name",
			sig:  repository.CommitSignature{Name: injectedAngleName(), Email: "attacker@example.com"},
		},
	}
	for _, tc := range contexts {
		t.Run(tc.name, func(t *testing.T) {
			repo := repoWithCommit(nil)
			ctx := repository.WithAuthorSignature(context.Background(), tc.sig)
			author, committer := repo.createSignature(ctx)
			requireSafePushedIdentity(t, author, committer)
		})
	}

	overrides := []struct {
		name   string
		commit *provisioning.CommitOptions
	}{
		{
			name: "author override name",
			commit: &provisioning.CommitOptions{
				AuthorName:  injectedAuthorName(),
				AuthorEmail: "bot@example.com",
			},
		},
		{
			name: "author override email",
			commit: &provisioning.CommitOptions{
				AuthorName:  "Sync Bot",
				AuthorEmail: injectedAuthorEmail(),
			},
		},
		{
			name: "author override angle brackets",
			commit: &provisioning.CommitOptions{
				AuthorName:  injectedAngleName(),
				AuthorEmail: "bot@example.com",
			},
		},
		{
			name: "signer override name",
			commit: &provisioning.CommitOptions{
				SignerName:  injectedAuthorNameCRLF(),
				SignerEmail: "signer@example.com",
			},
		},
		{
			name: "signer override email",
			commit: &provisioning.CommitOptions{
				SignerName:  "Bot Signer",
				SignerEmail: injectedAuthorEmail(),
			},
		},
		{
			name: "signer is author",
			commit: &provisioning.CommitOptions{
				SignerName:     injectedAngleName(),
				SignerEmail:    "signer@example.com",
				SignerIsAuthor: true,
			},
		},
	}
	for _, tc := range overrides {
		t.Run(tc.name, func(t *testing.T) {
			repo := repoWithCommit(tc.commit)
			author, committer := repo.createSignature(context.Background())
			requireSafePushedIdentity(t, author, committer)
		})
	}

	t.Run("unverified profile email is not the pushed committer", func(t *testing.T) {
		author, committer, attributed := signatureFromProfile(t, &identity.StaticRequester{
			Type:          authlib.TypeUser,
			UserID:        42,
			UserUID:       "user-42",
			Name:          "Attacker",
			Login:         "attacker",
			Email:         victimEmail,
			EmailVerified: false,
		})
		if !attributed {
			return
		}
		got := pushedIdentity(t, author, committer)
		require.NotEqual(t, victimEmail, got.authorEmail)
		require.NotEqual(t, victimEmail, got.committerEmail)
		requireSafeIdentity(t, got)
	})

	t.Run("profile header injection is not the pushed committer", func(t *testing.T) {
		author, committer, attributed := signatureFromProfile(t, &identity.StaticRequester{
			Type:          authlib.TypeUser,
			UserID:        42,
			UserUID:       "user-42",
			Name:          injectedAuthorName(),
			Login:         "attacker",
			Email:         injectedAuthorEmail(),
			EmailVerified: false,
		})
		if !attributed {
			return
		}
		requireSafePushedIdentity(t, author, committer)
	})
}

func signatureFromProfile(t *testing.T, requester identity.Requester) (nanogit.Author, nanogit.Committer, bool) {
	t.Helper()
	ctx := identity.WithRequester(context.Background(), requester)
	sig, ok := auth.GetUserSignature(ctx)
	if !ok {
		return nanogit.Author{}, nanogit.Committer{}, false
	}
	repo := repoWithCommit(nil)
	ctx = repository.WithAuthorSignature(ctx, sig)
	author, committer := repo.createSignature(ctx)
	return author, committer, true
}

func repoWithCommit(commit *provisioning.CommitOptions) *gitRepository {
	return &gitRepository{
		config: &provisioning.Repository{
			Spec: provisioning.RepositorySpec{
				Type:   provisioning.GitRepositoryType,
				Commit: commit,
			},
		},
	}
}

type recordedIdentity struct {
	authorName     string
	authorEmail    string
	committerName  string
	committerEmail string
	raw            string
}

func requireSafePushedIdentity(t *testing.T, author nanogit.Author, committer nanogit.Committer) {
	t.Helper()
	requireSafeIdentity(t, pushedIdentity(t, author, committer))
}

func requireSafeIdentity(t *testing.T, got recordedIdentity) {
	t.Helper()
	for _, value := range []string{got.authorName, got.authorEmail, got.committerName, got.committerEmail} {
		require.NotContains(t, value, forgedEmail)
		require.NotContains(t, value, "Forged Person")
		require.NotContains(t, value, "\n")
		require.NotContains(t, value, "\r")
		require.NotContains(t, value, "<")
		require.NotContains(t, value, ">")
	}
	requireSingleIdentityHeaders(t, got.raw)
}

func requireSingleIdentityHeaders(t *testing.T, raw string) {
	t.Helper()
	require.Equal(t, 1, countHeader(raw, "author "))
	require.Equal(t, 1, countHeader(raw, "committer "))
}

func countHeader(raw, prefix string) int {
	n := 0
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, prefix) {
			n++
		}
	}
	return n
}

// pushedIdentity serializes author and committer the way nanogit
// stagedWriter.Commit does (Identity fields copied into PackfileCommit.Build)
// and pushes that commit to a local git receive-pack. The returned names are
// what git log reports on the remote after the push.
func pushedIdentity(t *testing.T, author nanogit.Author, committer nanogit.Committer) recordedIdentity {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("git is required to read the commit identity: %v", err)
	}

	base := t.TempDir()
	git(t, base, "init", "-q", "-b", "main")
	git(t, base, "config", "user.email", "base@example.com")
	git(t, base, "config", "user.name", "Base")
	require.NoError(t, os.WriteFile(filepath.Join(base, "file.txt"), []byte("hello\n"), 0o644))
	git(t, base, "add", "file.txt")
	git(t, base, "commit", "-q", "-m", "base")
	tree := strings.TrimSpace(gitOut(t, base, "rev-parse", "HEAD^{tree}"))
	parent := strings.TrimSpace(gitOut(t, base, "rev-parse", "HEAD"))

	raw := commitObject(t, author, committer, tree, parent)

	remote := t.TempDir()
	git(t, base, "init", "--bare", "-q", remote)
	git(t, base, "remote", "add", "origin", remote)
	git(t, base, "push", "-q", "origin", "main")

	cmd := gitCmd(base, "hash-object", "-t", "commit", "--literally", "-w", "--stdin")
	cmd.Stdin = strings.NewReader(string(raw))
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "hash-object: %s", out)
	objectHash := strings.TrimSpace(string(out))

	git(t, base, "update-ref", "refs/heads/main", objectHash)
	git(t, base, "push", "-q", "origin", "main")

	logLine := gitOut(t, remote, "log", "-1", "--format=%an%x00%ae%x00%cn%x00%ce", "main")
	parts := strings.Split(strings.TrimRight(logLine, "\n"), "\x00")
	require.Len(t, parts, 4, "git log identity %q", logLine)
	return recordedIdentity{
		authorName:     parts[0],
		authorEmail:    parts[1],
		committerName:  parts[2],
		committerEmail: parts[3],
		raw:            string(raw),
	}
}

func commitObject(t *testing.T, author nanogit.Author, committer nanogit.Committer, treeHex, parentHex string) []byte {
	t.Helper()
	treeHash, err := hash.FromHex(treeHex)
	require.NoError(t, err)
	parentHash, err := hash.FromHex(parentHex)
	require.NoError(t, err)
	// Same field copy as nanogit stagedWriter.Commit before AddCommit.
	authorIdentity := &protocol.Identity{
		Name:      author.Name,
		Email:     author.Email,
		Timestamp: author.Time.Unix(),
		Timezone:  author.Time.Format("-0700"),
	}
	committerIdentity := &protocol.Identity{
		Name:      committer.Name,
		Email:     committer.Email,
		Timestamp: committer.Time.Unix(),
		Timezone:  committer.Time.Format("-0700"),
	}
	return (&protocol.PackfileCommit{
		Tree:      treeHash,
		Parent:    parentHash,
		Author:    authorIdentity,
		Committer: committerIdentity,
		Message:   "save dashboard\n",
	}).Build()
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	out, err := gitCmd(dir, args...).CombinedOutput()
	require.NoError(t, err, "git %s: %s", strings.Join(args, " "), out)
}

func gitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := gitCmd(dir, args...).CombinedOutput()
	require.NoError(t, err, "git %s: %s", strings.Join(args, " "), out)
	return string(out)
}

func gitCmd(dir string, args ...string) *exec.Cmd {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	return cmd
}
