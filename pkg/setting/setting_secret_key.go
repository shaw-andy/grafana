package setting

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/ini.v1"
)

const secretKeyName = "secret_key"

// shippedSecretKeys returns every non-empty secret_key value from the defaults file.
// Those values are public, so they must never become the key used for encryption or signing.
func shippedSecretKeys(defaults *ini.File) map[string]struct{} {
	shipped := make(map[string]struct{})
	for _, section := range defaults.Sections() {
		if !isEncryptionSecretKeySection(section.Name()) || !section.HasKey(secretKeyName) {
			continue
		}
		if v := strings.TrimSpace(section.Key(secretKeyName).String()); v != "" {
			shipped[v] = struct{}{}
		}
	}
	return shipped
}

func isEncryptionSecretKeySection(name string) bool {
	return name == "security" || strings.HasPrefix(name, ProviderPrefix+"secret_key.")
}

// replaceShippedSecretKeys swaps any secret_key still set to a shipped value for a random key
// generated once per installation and persisted under the data path, outside the database.
func (cfg *Cfg) replaceShippedSecretKeys(parsedFile *ini.File, shipped map[string]struct{}) error {
	if len(shipped) == 0 {
		return nil
	}

	for _, section := range parsedFile.Sections() {
		name := section.Name()
		if !isEncryptionSecretKeySection(name) || !section.HasKey(secretKeyName) {
			continue
		}
		if _, isShipped := shipped[strings.TrimSpace(section.Key(secretKeyName).String())]; !isShipped {
			continue
		}

		// Environment overrides are re-applied on every SectionWithEnvOverrides lookup,
		// so a replaced value would be reverted to the shipped one.
		envKey := EnvKey(name, secretKeyName)
		if _, isShipped := shipped[strings.TrimSpace(os.Getenv(envKey))]; isShipped {
			return fmt.Errorf("%s is set to the secret_key value shipped in conf/defaults.ini; set it to a unique random value", envKey)
		}

		key, created, err := loadOrCreateInstanceSecretKey(filepath.Join(cfg.DataPath, instanceSecretKeyFileName(name)))
		if err != nil {
			return fmt.Errorf("[%s] secret_key is the value shipped in conf/defaults.ini and a unique key could not be loaded or generated: %w", name, err)
		}
		section.Key(secretKeyName).SetValue(key)

		if created {
			cfg.Logger.Warn("secret_key was the value shipped in conf/defaults.ini; generated a unique key for this installation. Secrets encrypted with the shipped value can no longer be decrypted. Set secret_key explicitly and identically on every instance when running more than one.", "section", name)
		}
	}
	return nil
}

func instanceSecretKeyFileName(section string) string {
	if section == "security" {
		return secretKeyName
	}
	return strings.TrimPrefix(section, ProviderPrefix) + "." + secretKeyName
}

func loadOrCreateInstanceSecretKey(path string) (string, bool, error) {
	if key, err := readInstanceSecretKey(path); err == nil {
		return key, false, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", false, err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return "", false, err
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", false, err
	}
	key := base64.RawURLEncoding.EncodeToString(raw)

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			// Another process created it first; use its key so both agree.
			existing, readErr := readInstanceSecretKey(path)
			return existing, false, readErr
		}
		return "", false, err
	}
	if _, err := f.WriteString(key); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", false, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", false, err
	}
	return key, true, nil
}

func readInstanceSecretKey(path string) (string, error) {
	// nolint:gosec
	content, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	key := strings.TrimSpace(string(content))
	if key == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return key, nil
}
