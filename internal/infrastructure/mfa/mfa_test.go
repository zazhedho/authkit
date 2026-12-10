package mfa

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestHOTP(t *testing.T) {
	secret := []byte("12345678901234567890")
	for step, want := range []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"} {
		if got := Code(secret, int64(step)); got != want {
			t.Errorf("step %d: got %q want %q", step, got, want)
		}
	}
}

func TestTOTP(t *testing.T) {
	secret := []byte("12345678901234567890")
	for _, v := range []struct {
		seconds int64
		code    string
	}{{59, "287082"}, {1111111109, "081804"}, {1111111111, "050471"}, {1234567890, "005924"}, {2000000000, "279037"}, {20000000000, "353130"}} {
		now := time.Unix(v.seconds, 0)
		if got := Code(secret, Step(now)); got != v.code {
			t.Errorf("time %d: got %q want %q", v.seconds, got, v.code)
		}
		if _, ok := Verify(secret, v.code, now); !ok {
			t.Errorf("time %d: verification failed", v.seconds)
		}
	}
	if Step(time.Unix(-1, 0)) != -1 {
		t.Error("negative time must round down")
	}
}

func TestVerifyDriftAndMalformed(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(3000, 0)
	for delta := int64(-2); delta <= 2; delta++ {
		step, ok := Verify(secret, Code(secret, 100+delta), now)
		if ok != (delta >= -1 && delta <= 1) || (ok && step != 100+delta) {
			t.Errorf("delta %d: %d %v", delta, step, ok)
		}
	}
	for _, code := range []string{"", "12345", "1234567", "12345x", "１２３４５６", "12\x00345"} {
		if _, ok := Verify(secret, code, now); ok {
			t.Errorf("accepted %q", code)
		}
	}
}

func TestVerifyCollisionReturnsHighestStep(t *testing.T) {
	secret := []byte("collision search")
	previous := Code(secret, 1)
	for step := int64(2); step < 5000000; step++ {
		code := Code(secret, step)
		if code == previous {
			first, ok := Verify(secret, code, time.Unix((step-1)*30, 0))
			if !ok || first != step {
				t.Fatalf("first window: got %d, %v; want %d", first, ok, step)
			}
			next, ok := Verify(secret, code, time.Unix(step*30, 0))
			if ok && next > first {
				t.Fatalf("replay accepted as fresher step %d after %d", next, first)
			}
			return
		}
		previous = code
	}
	t.Fatal("no adjacent collision found")
}

func TestVerifyEpochBoundaries(t *testing.T) {
	secret := []byte("epoch secret")
	for _, now := range []time.Time{time.Unix(-1, 0), time.Unix(-1, 999999999)} {
		if _, ok := Verify(secret, Code(secret, -1), now); ok {
			t.Errorf("accepted code before epoch at %v", now)
		}
	}
	for _, seconds := range []int64{0, 29} {
		now := time.Unix(seconds, 0)
		if _, ok := Verify(secret, Code(secret, -1), now); ok {
			t.Errorf("accepted negative step at %d", seconds)
		}
		for _, step := range []int64{0, 1} {
			if got, ok := Verify(secret, Code(secret, step), now); !ok || got != step {
				t.Errorf("time %d, step %d: got %d, %v", seconds, step, got, ok)
			}
		}
	}
	if got, ok := Verify(secret, Code(secret, 0), time.Unix(30, 0)); !ok || got != 0 {
		t.Errorf("previous step at boundary: %d, %v", got, ok)
	}
}

func FuzzVerify(f *testing.F) {
	f.Add([]byte("secret"), "123456", int64(0))
	f.Add([]byte{}, "", int64(-1))
	f.Fuzz(func(t *testing.T, secret []byte, code string, seconds int64) {
		Verify(secret, code, time.Unix(seconds, 0))
	})
}

func TestSecretAndURI(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil || len(secret) != 20 {
		t.Fatalf("secret length %d: %v", len(secret), err)
	}
	if len(EncodeSecret(secret)) != 32 || strings.Contains(EncodeSecret(secret), "=") {
		t.Fatal("bad encoding")
	}
	issuer, account := "Iss /?& ü", "Acc /?& 雪"
	raw, err := OTPAuthURI(issuer, account, secret)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/"+issuer+":"+account {
		t.Errorf("bad label %q", raw)
	}
	q := u.Query()
	if len(q) != 5 || q.Get("issuer") != issuer || q.Get("secret") != EncodeSecret(secret) || q.Get("algorithm") != "SHA1" || q.Get("digits") != "6" || q.Get("period") != "30" {
		t.Errorf("bad query %v", q)
	}
	if strings.Count(u.EscapedPath(), ":") != 1 {
		t.Errorf("unescaped label colon: %s", u.EscapedPath())
	}
}

func TestOTPAuthURIRejectsAmbiguousLabels(t *testing.T) {
	for _, tc := range [][2]string{{"", "user"}, {"issuer", ""}, {"is:suer", "user"}, {"issuer", "us:er"}} {
		if _, err := OTPAuthURI(tc[0], tc[1], []byte("secret")); err == nil {
			t.Errorf("accepted invalid label %q %q", tc[0], tc[1])
		}
	}
}

func TestKeyRingValidation(t *testing.T) {
	for _, tc := range []struct {
		keys    map[string][]byte
		current string
	}{
		{nil, "x"}, {map[string][]byte{"x": make([]byte, 31)}, "x"}, {map[string][]byte{"": make([]byte, 32)}, ""}, {map[string][]byte{"x:y": make([]byte, 32)}, "x:y"}, {map[string][]byte{"x": make([]byte, 32)}, "y"},
	} {
		if _, err := NewKeyRing(tc.keys, tc.current); err == nil {
			t.Errorf("accepted invalid ring %q", tc.current)
		}
	}
}

func TestKeyRingRejectsDuplicateKeysAndRelabeling(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	if _, err := NewKeyRing(map[string][]byte{"old": key, "new": bytes.Clone(key)}, "new"); err == nil {
		t.Error("duplicate key bytes accepted")
	}
	ring, err := NewKeyRing(map[string][]byte{"old": key}, "old")
	if err != nil {
		t.Fatal(err)
	}
	ring.keys["new"] = ring.keys["old"]
	sealed, err := ring.Seal([]byte("private"), []byte("user"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ring.Open("new:"+strings.TrimPrefix(sealed, "old:"), []byte("user")); err == nil {
		t.Error("relabeling accepted")
	}
}

func TestKeyRingRejectsNonCanonicalEncoding(t *testing.T) {
	ring, err := NewKeyRing(map[string][]byte{"key": make([]byte, 32)}, "key")
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := ring.Seal(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, sealed[len(sealed)-1])
	badBits := sealed[:len(sealed)-1] + string(alphabet[last+1])
	for _, bad := range []string{badBits, sealed + "\r", sealed + "\n", sealed + "="} {
		if _, _, err := ring.Open(bad, nil); err == nil {
			t.Errorf("accepted noncanonical encoding %q", bad)
		}
	}
}

func TestKeyRingRoundTripTamperRotation(t *testing.T) {
	keys := map[string][]byte{"old": bytes.Repeat([]byte{1}, 32), "new": bytes.Repeat([]byte{2}, 32)}
	old, err := NewKeyRing(keys, "old")
	if err != nil {
		t.Fatal(err)
	}
	ring, err := NewKeyRing(keys, "new")
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := old.Seal([]byte("private"), []byte("user"))
	if err != nil {
		t.Fatal(err)
	}
	plain, id, err := ring.Open(sealed, []byte("user"))
	if err != nil || string(plain) != "private" || id != "old" || !ring.NeedsRotation(id) || ring.NeedsRotation("new") {
		t.Fatalf("rotation/open: %q %q %v", plain, id, err)
	}
	if _, _, err := ring.Open(sealed, []byte("other")); err == nil {
		t.Error("wrong AAD accepted")
	}
	parts := strings.SplitN(sealed, ":", 2)
	if len(parts) != 2 {
		t.Fatalf("bad sealed format")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	for i := range raw {
		changed := bytes.Clone(raw)
		changed[i] ^= 1
		if _, _, err := ring.Open(parts[0]+":"+base64.RawURLEncoding.EncodeToString(changed), []byte("user")); err == nil {
			t.Errorf("tampering byte %d accepted", i)
		}
	}
	for _, bad := range []string{"unknown:" + parts[1], "no-separator", "new:", "new:!!!", "new:" + base64.RawURLEncoding.EncodeToString(raw[:11])} {
		_, _, err := ring.Open(bad, []byte("user"))
		if err == nil {
			t.Errorf("accepted %q", bad)
		} else if strings.Contains(err.Error(), "unknown") || strings.Contains(err.Error(), "private") {
			t.Error("error leaks material")
		}
	}
	next, err := ring.Seal([]byte("private"), []byte("user"))
	if err != nil || !strings.HasPrefix(next, "new:") {
		t.Fatalf("current key: %q %v", next, err)
	}
	seen := map[string]bool{}
	for i := 0; i < 256; i++ {
		s, err := ring.Seal([]byte("same"), nil)
		if err != nil || seen[s] {
			t.Fatal("seal failed or repeated nonce")
		}
		seen[s] = true
	}
}

func TestBackupCodes(t *testing.T) {
	codes, hashes, err := GenerateBackupCodes(128)
	if err != nil || len(codes) != 128 || len(hashes) != 128 {
		t.Fatalf("generation: %d %d %v", len(codes), len(hashes), err)
	}
	seen := map[string]bool{}
	for i, code := range codes {
		if len(code) != 11 || code[5] != '-' || seen[code] {
			t.Errorf("bad or duplicate code %q", code)
		}
		seen[code] = true
		hash, ok := HashBackupCode(code)
		if !ok || hash != hashes[i] || len(hash) != 64 || !MatchBackupCode(code, hash) {
			t.Errorf("bad hash/match")
		}
	}
	if _, _, err := GenerateBackupCodes(-1); err == nil {
		t.Error("negative count accepted")
	}
}

func TestBackupNormalization(t *testing.T) {
	base, ok := HashBackupCode("01123-45678")
	if !ok {
		t.Fatal("valid code rejected")
	}
	for _, input := range []string{"0112345678", "OIL23-45678", "oil2345678"} {
		got, ok := HashBackupCode(input)
		if !ok || got != base || !MatchBackupCode(input, base) {
			t.Errorf("normalization %q", input)
		}
	}
	for _, input := range []string{"", "01234", "01234-5678", "01234--56789", "012345-6789", "01234 56789", "01234-U6789", "01234-5678é"} {
		if _, ok := HashBackupCode(input); ok || MatchBackupCode(input, base) {
			t.Errorf("accepted %q", input)
		}
	}
	if MatchBackupCode("0112345678", strings.Repeat("0", 64)) || MatchBackupCode("0112345678", "bad") {
		t.Error("wrong hash accepted")
	}
}
