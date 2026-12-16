package specvec

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"time"
)

// Note is written into every file.
const Note = "Test vectors for the LedgerNode Bridge protocol. Every key, secret and identifier here is a public " +
	"test value: never use one outside tests. Byte strings are given as base64url (as on the wire) or hex " +
	"(with a _hex suffix); an implementation reproduces the hex, the JSON copies are for reading."

// seq returns n bytes counting up from start, wrapping after 0xff.
func seq(start byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = start + byte(i)
	}
	return out
}

// fixedReader yields the given bytes, then fails, so a test notices a construction that reads more.
type fixedReader struct{ b []byte }

func (r *fixedReader) Read(p []byte) (int, error) {
	if len(r.b) < len(p) {
		panic("fixed randomness exhausted")
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

func rnd(start byte) *fixedReader { return &fixedReader{b: seq(start, 32)} }

// Fixed material shared by the files.
var (
	bridgeSeed   = seq(0x10, 32)
	bankSeed     = seq(0x30, 32)
	phoneSignPri = seq(0x60, 32)
	phoneRecvPri = seq(0x80, 32)
	challengePri = seq(0x70, 32)
	otherSeed    = seq(0xc8, 32)

	installationID = "a0a1a2a3-a4a5-46a7-a8a9-aaabacadaeaf"
	connectorID    = "b0b1b2b3-b4b5-46b7-b8b9-babbbcbdbebf"
	recipientID    = "c0c1c2c3-c4c5-46c7-88c9-cacbcccdcecf"
	deviceSlotID   = "d0d1d2d3-d4d5-46d7-98d9-dadbdcdddedf"
	passSlotID     = "5a5b5c5d-5e5f-4061-a263-646566676869" //nolint:gosec // a slot id, not a credential
	recoverySlotID = "7a7b7c7d-7e7f-4081-8283-848586878889"
	epoch          = uint64(5)
	origin         = "https://bridge.example.ts.net"
	pairingSecret  = seq(0x40, 32)
	deviceToken    = seq(0x50, 32)
	unlockCred     = seq(0xe0, 32)
	rootKey        = seq(0xb0, 32)
	appVersion     = "1.0.0 (100)"
	idempotencyKey = "0b0c0d0e-0f10-4112-9314-151617181920"
	jobID          = "6a6b6c6d-6e6f-4071-b273-747576777879"
	deliveryID     = "1d1e1f20-2122-4324-a526-2728292a2b2c"
	delivery2ID    = "2d2e2f30-3132-4334-b536-3738393a3b3c"
	exportIDs      = []string{
		"e1e2e3e4-e5e6-47e8-89ea-ebecedeeeff0",
		"e2e3e4e5-e6e7-48e9-8aeb-ecedeeeff0f1",
		"e3e4e5e6-e7e8-49ea-8bec-edeeeff0f1f2",
	}
	export2IDs = []string{
		"f1f2f3f4-f5f6-47f8-99fa-fbfcfdfeff00",
		"f2f3f4f5-f6f7-48f9-9afb-fcfdfeff0001",
	}
	expiresAt = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
)

func bridgeKey() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bridgeSeed) }
func bankKey() ed25519.PrivateKey   { return ed25519.NewKeyFromSeed(bankSeed) }
func otherKey() ed25519.PrivateKey  { return ed25519.NewKeyFromSeed(otherSeed) }
func pubOf(k ed25519.PrivateKey) []byte {
	return k.Public().(ed25519.PublicKey)
}

func must(ok bool, what string) {
	if !ok {
		panic("vector check failed: " + what)
	}
}

func errName(err error) string {
	if err == nil {
		return "ok"
	}
	return err.Error()
}

// Generate returns every vector file by name.
func Generate() map[string][]byte {
	out := map[string][]byte{}
	for name, v := range map[string]Obj{
		"pairing-v1.json": pairingVectors(),
		"unlock-v1.json":  unlockVectors(),
		"sync-v1.json":    syncVectors(),
		"outbox-v1.json":  outboxVectors(),
	} {
		out[name] = pretty(v)
	}
	return out
}

// pretty writes a vector file: indented JSON with sorted members, ending in a newline.
func pretty(v Obj) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	if err := e.Encode(toPlain(v)); err != nil {
		panic(err)
	}
	return b.Bytes()
}

func toPlain(v any) any {
	switch x := v.(type) {
	case Obj:
		m := map[string]any{}
		for k, e := range x {
			m[k] = toPlain(e)
		}
		return m
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = toPlain(e)
		}
		return out
	case []Obj:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = toPlain(e)
		}
		return out
	default:
		return v
	}
}

// ---- pairing

func theQR() QR {
	return QR{BridgeKey: B64(pubOf(bridgeKey())), Origin: origin, PairingSecret: B64(pairingSecret)}
}

func thePhone() Phone {
	return Phone{InstallationID: installationID, RecipientKey: B64(PublicP256(phoneRecvPri)),
		SigningKey: B64(PublicP256(phoneSignPri))}
}

func pairingVectors() Obj {
	q, p := theQR(), thePhone()
	text := q.Text()
	got, err := ParseQR(text)
	must(err == nil && got == q, "qr parses")
	must(len(text) == 168+len(origin), "qr length")

	// The longest origin that fits: 163 characters (a 155-character host), 331 bytes.
	long := "https://" + strings.Repeat("a", 59) + "." + strings.Repeat("b", 59) + "." + strings.Repeat("c", 31) + ".com"
	longQR := QR{BridgeKey: q.BridgeKey, Origin: long, PairingSecret: q.PairingSecret}
	must(len(long) == 163 && len(longQR.Text()) == MaxQRText, "max qr")
	_, err = ParseQR(longQR.Text())
	must(err == nil, "max qr parses")
	tooLong := QR{BridgeKey: q.BridgeKey, Origin: strings.Replace(long, ".com", ".coma", 1), PairingSecret: q.PairingSecret}

	// Pasted text: the same document broken by a terminal.
	t := string(text)
	pastes := []Obj{}
	for _, v := range []struct{ name, text string }{
		{"as printed", t},
		{"three lines, as a terminal wraps it", t[:80] + "\n" + t[80:160] + "\r\n" + t[160:]},
		{"leading and trailing white space", "  \t" + t + "\n\n"},
	} {
		got, err := ParseQR([]byte(StripWhite(v.text)))
		must(err == nil && got == q, "paste "+v.name)
		pastes = append(pastes, Obj{"name": v.name, "text": v.text})
	}

	replace := func(old, new string) string { return strings.Replace(t, old, new, 1) }
	qrRejects := []Obj{}
	for _, c := range []struct{ name, text string }{
		{"longer than 331 bytes", string(tooLong.Text())},
		{"members in another order", `{"origin":"` + q.Origin + `","bridge_key":"` + q.BridgeKey + `","pairing_secret":"` + q.PairingSecret + `","protocol":"lnbridge-pair","v":1}`},
		{"a member too many", replace(`"v":1}`, `"v":1,"x":1}`)},
		{"a member missing", replace(`,"protocol":"lnbridge-pair"`, ``)},
		{"a member twice", replace(`"v":1}`, `"v":1,"v":1}`)},
		{"trailing data", t + "{}"},
		{"an escaped character", replace(`https:`, `https:\/`)},
		{"not ASCII", replace(`bridge.example`, "brïdge.example")},
		{"version 2", replace(`"v":1}`, `"v":2}`)},
		{"version as text", replace(`"v":1}`, `"v":"1"}`)},
		{"another protocol", replace(`lnbridge-pair`, `ln-pair`)},
		{"bridge key of 31 bytes", replace(q.BridgeKey, B64(pubOf(bridgeKey())[:31]))},
		{"bridge key with a character of standard base64", replace(q.BridgeKey, "+"+q.BridgeKey[1:])},
		{"bridge key with padding", replace(q.BridgeKey, q.BridgeKey+"=")},
		{"plain http", replace(`https://`, `http://`)},
		{"a port", replace(`ts.net"`, `ts.net:443"`)},
		{"a trailing slash", replace(`ts.net"`, `ts.net/"`)},
		{"upper case", replace(`bridge.example`, `Bridge.example`)},
		{"no dot", replace(origin, `https://bridge`)},
		{"secret of 33 bytes", replace(q.PairingSecret, B64(append(append([]byte{}, pairingSecret...), 1)))},
		{"secret all zero", replace(q.PairingSecret, B64(make([]byte, 32)))},
	} {
		_, err := ParseQR([]byte(c.text))
		must(err != nil, "qr reject "+c.name)
		qrRejects = append(qrRejects, Obj{"name": c.name, "text": c.text, "error": errName(err)})
	}

	mac := ConfirmationMAC(q, p)
	body := CompleteBody(mac, p)
	ph, code := CheckComplete(q, body)
	must(code == "" && ph == p, "complete accepted")

	completeRejects := []Obj{}
	other := Phone{InstallationID: p.InstallationID, RecipientKey: B64(PublicP256(seq(0x90, 32))), SigningKey: p.SigningKey}
	flipped, _ := UnB64(mac, 32)
	flipped = append([]byte{}, flipped...)
	flipped[0] ^= 1
	bs := string(body)
	for _, c := range []struct{ name, body string }{
		{"one bit of the MAC changed", string(CompleteBody(B64(flipped), p))},
		{"another recipient key under the same MAC", string(CompleteBody(mac, other))},
		{"members in another order", `{"phone":` + string(Canon(p.obj())) + `,"confirmation_mac":"` + mac + `"}`},
		{"MAC of 31 bytes", strings.Replace(bs, mac, mac[:41], 1)},
		{"another protocol", strings.Replace(bs, `"protocol":"lnbridge-pair"`, `"protocol":"ln-pair"`, 1)},
		{"installation id in upper case", strings.Replace(bs, installationID, strings.ToUpper(installationID), 1)},
		{"recipient key off the curve", strings.Replace(bs, p.RecipientKey, B64(append([]byte{4}, seq(1, 64)...)), 1)},
		{"the same key twice", string(CompleteBody(mac, Phone{InstallationID: p.InstallationID, RecipientKey: p.SigningKey, SigningKey: p.SigningKey}))},
	} {
		_, code := CheckComplete(q, []byte(c.body))
		must(code != "", "complete reject "+c.name)
		completeRejects = append(completeRejects, Obj{"name": c.name, "body": c.body, "error": code})
	}

	// The answer.
	recvPub := PublicP256(phoneRecvPri)
	enr := Enrollment{ConnectorID: connectorID, RecipientID: recipientID, UnlockSlotID: deviceSlotID,
		RecipientKey: recvPub, Epoch: epoch}
	aad := enr.AAD()
	plain := EnrollmentPlaintext(unlockCred)
	must(len(aad) == 119 && len(plain) == 80, "enrollment sizes")
	enc, ct := Seal(rnd(0x01), recvPub, InfoEnrollment, aad, plain)
	must(len(enc) == 65 && len(ct) == 96, "enrollment output")
	ans := PairAnswer{BankKey: B64(pubOf(bankKey())), ConnectorID: connectorID, RecipientID: recipientID,
		UnlockSlotID: deviceSlotID, Token: B64(deviceToken), EncapsulatedKey: B64(enc), Ciphertext: B64(ct),
		RequestSHA256: B64(SHA256(body)), Epoch: epoch}
	inner := ans.Inner()
	envelope := SignDocument(bridgeKey(), inner)
	opened, cred, err := OpenPairAnswer(pubOf(bridgeKey()), envelope, body, phoneRecvPri)
	must(err == nil && opened == ans && bytes.Equal(cred, unlockCred), "answer opens")

	resign := func(a PairAnswer) []byte { return SignDocument(bridgeKey(), a.Inner()) }
	badCT, _ := UnB64(ans.Ciphertext, 96)
	badCT = append([]byte{}, badCT...)
	badCT[10] ^= 1
	answerRejects := []Obj{}
	for _, c := range []struct {
		name     string
		envelope []byte
	}{
		{"signed by another key (a false Bridge, or one moved without its identity volume)", SignDocument(otherKey(), inner)},
		{"one bit of the signature changed", flipSig(envelope)},
		{"body changed, signature kept", swapBody(envelope, func() PairAnswer { a := ans; a.Token = B64(seq(0x51, 32)); return a }().Inner())},
		{"the inner document alone, unsigned", inner},
		{"a challenge answer offered as a pairing answer", SignDocument(bridgeKey(), ChallengeInner([]byte("{}")))},
		{"answer to another request", resign(func() PairAnswer { a := ans; a.RequestSHA256 = B64(SHA256([]byte("{}"))); return a }())},
		{"enrollment changed and signed again", resign(func() PairAnswer { a := ans; a.Ciphertext = B64(badCT); return a }())},
		{"token of 31 bytes", resign(func() PairAnswer { a := ans; a.Token = B64(deviceToken[:31]); return a }())},
		{"epoch changed, so the enrollment AAD differs", resign(func() PairAnswer { a := ans; a.Epoch = 6; return a }())},
	} {
		_, _, err := OpenPairAnswer(pubOf(bridgeKey()), c.envelope, body, phoneRecvPri)
		must(err != nil, "answer reject "+c.name)
		answerRejects = append(answerRejects, Obj{"name": c.name, "envelope": string(c.envelope), "error": errName(err)})
	}

	return Obj{
		"format": "lnbridge-pairing-vectors-v1",
		"note":   Note,
		"inputs": Obj{
			"bridge_seed_hex":                Hex(bridgeSeed),
			"bridge_public_key":              B64(pubOf(bridgeKey())),
			"bank_seed_hex":                  Hex(bankSeed),
			"bank_public_key":                B64(pubOf(bankKey())),
			"other_seed_hex":                 Hex(otherSeed),
			"origin":                         origin,
			"pairing_secret":                 B64(pairingSecret),
			"installation_id":                installationID,
			"phone_recipient_private_hex":    Hex(phoneRecvPri),
			"phone_recipient_public_key":     p.RecipientKey,
			"phone_signing_private_hex":      Hex(phoneSignPri),
			"phone_signing_public_key":       p.SigningKey,
			"connector_id":                   connectorID,
			"recipient_id":                   recipientID,
			"unlock_slot_id":                 deviceSlotID,
			"storage_key_epoch":              epoch,
			"device_token":                   B64(deviceToken),
			"device_unlock_credential":       B64(unlockCred),
			"enrollment_hpke_randomness_hex": Hex(seq(0x01, 32)),
		},
		"qr": Obj{
			"text":                t,
			"length":              len(text),
			"longest_origin":      long,
			"longest_text_length": len(longQR.Text()),
			"paste_variants":      pastes,
			"rejections":          qrRejects,
		},
		"confirmation": Obj{
			"canonical_qr_hex":    Hex(CanonicalQR(q)),
			"canonical_phone_hex": Hex(CanonicalPhone(p)),
			"mac_input_hex":       Hex(MACInput(q, p)),
			"confirmation_mac":    mac,
		},
		"complete": Obj{
			"body":        bs,
			"body_sha256": B64(SHA256(body)),
			"rejections":  completeRejects,
		},
		"enrollment": Obj{
			"recipient_key_id": B64(KeyID(recvPub)),
			"aad_hex":          Hex(aad),
			"plaintext":        string(plain),
			"encapsulated_key": B64(enc),
			"ciphertext":       B64(ct),
		},
		"answer": Obj{
			"inner":      string(inner),
			"envelope":   string(envelope),
			"signed_hex": Hex(append([]byte(DomainSigned), inner...)),
			"rejections": answerRejects,
		},
	}
}

func flipSig(envelope []byte) []byte {
	o, _ := ParseCanonical(envelope, MaxSignedDocument)
	s, _ := Str(o, "signature")
	b, _ := UnB64(s, 64)
	b = append([]byte{}, b...)
	b[5] ^= 1
	o["signature"] = B64(b)
	return Canon(o)
}

func swapBody(envelope, inner []byte) []byte {
	o, _ := ParseCanonical(envelope, MaxSignedDocument)
	o["body"] = B64(inner)
	return Canon(o)
}

// ---- unlock

func unlockVectors() Obj {
	slotCase := func(name, kind, slotID string, cred []byte) Obj {
		s, err := DeriveSlot(cred, connectorID, kind, slotID)
		must(err == nil, name)
		return Obj{"name": name, "kind": kind, "connector_id": connectorID, "slot_id": slotID,
			"credential_hex": Hex(cred), "salt_hex": Hex(s.Salt), "info_hex": Hex(s.Info), "seed_hex": Hex(s.Seed),
			"public_key_hex": Hex(s.Public), "private_key_hex": Hex(s.Private)}
	}

	// Passphrase slots: one at the default cost with a generated passphrase, one cheap with a chosen one.
	genRandom := seq(0xf1, 15)
	generated := GeneratedPassphrase(genRandom)
	must(len(generated) == 29, "generated passphrase length")
	passCases := []Obj{}
	for _, c := range []struct {
		name, passphrase string
		salt             []byte
		p                Argon2Params
	}{
		{"generated passphrase, default cost", generated, seq(0xa0, 16), DefaultArgon2},
		{"chosen passphrase, lowest cost", "correct horse battery staple", seq(0xa8, 16), Argon2Params{MemoryKiB: Argon2MinMemoryKiB, Passes: 1, Parallelism: 1}},
	} {
		if c.passphrase != generated {
			must(ValidChosenPassphrase(c.passphrase) == nil, "chosen ok")
		}
		cred, err := PassphraseCredential([]byte(c.passphrase), c.salt, c.p)
		must(err == nil, c.name)
		o := slotCase(c.name, KindPassphrase, passSlotID, cred)
		o["passphrase"] = c.passphrase
		o["argon2id"] = Obj{"salt_hex": Hex(c.salt), "memory_kib": uint64(c.p.MemoryKiB), "passes": uint64(c.p.Passes),
			"parallelism": uint64(c.p.Parallelism), "output_bytes": 32, "version": 19}
		passCases = append(passCases, o)
	}

	recoveryKey := seq(0x9c, 32)
	slots := []Obj{
		slotCase("device slot", KindDevice, deviceSlotID, unlockCred),
		slotCase("recovery slot", KindRecovery, recoverySlotID, recoveryKey),
	}

	// The same credential under each kind gives different keys.
	sep := []Obj{}
	seen := map[string]bool{}
	for _, k := range []string{KindDevice, KindPassphrase, KindRecovery} {
		s, _ := DeriveSlot(unlockCred, connectorID, k, deviceSlotID)
		must(!seen[Hex(s.Public)], "kinds separate")
		seen[Hex(s.Public)] = true
		sep = append(sep, Obj{"kind": k, "slot_id": deviceSlotID, "public_key_hex": Hex(s.Public)})
	}

	// ln-connector's published known answer for a device slot: Bridge must reproduce it unchanged.
	inh, _ := DeriveSlot(bytes.Repeat([]byte{0x91}, 32), "123e4567-e89b-42d3-a456-426614174000", KindDevice,
		"7c8d9e0f-1a2b-4c3d-8e4f-5a6b7c8d9e0f")
	must(Hex(inh.Seed) == "0585b1ca062ab1a347d8cdaf7ec7270024233f7d039f7e57f608c14aad285a14", "inherited seed")
	must(Hex(inh.Public) == "041e2d9d09d1e22e03d9c941509a9348978d8b14fb7f8f48cce51cbf637d298d00a3ba6ef7869a3507a76bf558876559e32db7b11f109bd0a939a70afe662c7654", "inherited public key")

	wrappers := []Obj{}
	for i, c := range []struct {
		kind, slotID string
		cred         []byte
	}{
		{KindDevice, deviceSlotID, unlockCred},
		{KindPassphrase, passSlotID, nil},
		{KindRecovery, recoverySlotID, recoveryKey},
	} {
		cred := c.cred
		if cred == nil {
			cred, _ = PassphraseCredential([]byte(generated), seq(0xa0, 16), DefaultArgon2)
		}
		s, _ := DeriveSlot(cred, connectorID, c.kind, c.slotID)
		aad := WrapperAAD(connectorID, recipientID, c.kind, c.slotID, epoch)
		start := byte(0xc1 + 0x20*i) //nolint:gosec // i is 0 to 2
		enc, ct := Seal(rnd(start), s.Public, InfoRootWrapper, aad, rootKey)
		got, ok := Open(s.Private, InfoRootWrapper, aad, enc, ct)
		must(ok && bytes.Equal(got, rootKey) && len(enc) == 65 && len(ct) == 48, "wrapper "+c.kind)
		other := WrapperAAD(connectorID, recipientID, c.kind, c.slotID, epoch+1)
		_, ok = Open(s.Private, InfoRootWrapper, other, enc, ct)
		must(!ok, "wrapper epoch bound")
		wrappers = append(wrappers, Obj{"kind": c.kind, "slot_id": c.slotID, "recipient_id": recipientID,
			"storage_key_epoch": epoch, "aad_hex": Hex(aad), "aad_length": len(aad),
			"hpke_randomness_hex": Hex(seq(start, 32)), "encapsulated_key_hex": Hex(enc), "ciphertext_hex": Hex(ct),
			"aad_with_next_epoch_hex": Hex(other)})
	}
	must(len(WrapperAAD(connectorID, recipientID, KindDevice, deviceSlotID, epoch)) == 116, "device aad")

	recText := RecoveryText(recoveryKey)
	k, err := ParseRecovery(recText)
	must(err == nil && bytes.Equal(k, recoveryKey), "recovery parses")
	recVariants := []Obj{}
	upper := strings.ToUpper(recText)
	spaced := strings.ReplaceAll(recText, "-", " ")
	compact := strings.ReplaceAll(recText, "-", "")
	confusable := RecoveryPrefix + "-" + strings.NewReplacer("0", "o", "1", "l").Replace(recText[len(RecoveryPrefix)+1:])
	for _, v := range []struct{ name, text string }{
		{"as printed", recText}, {"upper case", upper}, {"spaces for hyphens", spaced}, {"no separators", compact},
		{"o for 0 and l for 1", confusable},
	} {
		k, err := ParseRecovery(v.text)
		must(err == nil && bytes.Equal(k, recoveryKey), "recovery variant "+v.name)
		recVariants = append(recVariants, Obj{"name": v.name, "text": v.text})
	}
	recRejects := []Obj{}
	lastData := strings.IndexByte(Alphabet, compact[len(RecoveryPrefix)+51])
	pad := func(bit int) string {
		return compact[:len(RecoveryPrefix)+51] + string(Alphabet[lastData|bit]) + compact[len(RecoveryPrefix)+52:]
	}
	for _, c := range []struct{ name, text string }{
		{"one symbol changed", compact[:10] + string(Alphabet[(strings.IndexByte(Alphabet, compact[10])+1)%32]) + compact[11:]},
		{"one symbol missing", compact[:len(compact)-1]},
		{"another prefix", "lnrk1" + compact[len(RecoveryPrefix):]},
		{"a symbol outside the alphabet", compact[:12] + "u" + compact[13:]},
		{"lowest padding bit set", pad(1)},
		{"second padding bit set", pad(2)},
		{"highest padding bit set", pad(8)},
		{"all-zero key", RecoveryText(make([]byte, 32))},
	} {
		_, err := ParseRecovery(c.text)
		must(err != nil, "recovery reject "+c.name)
		recRejects = append(recRejects, Obj{"name": c.name, "text": c.text, "error": errName(err)})
	}

	chosenRejects := []Obj{}
	for _, c := range []struct{ name, text string }{
		{"15 bytes", "fifteen bytes!!"},
		{"129 bytes", strings.Repeat("a", 129)},
		{"not ASCII", "correct horse bättery staple"},
		{"a tab", "correct horse\tbattery staple"},
		{"a space at the end", "correct horse battery staple "},
	} {
		must(ValidChosenPassphrase(c.text) != nil, "chosen reject "+c.name)
		chosenRejects = append(chosenRejects, Obj{"name": c.name, "text": c.text, "error": ErrPassphraseRule.Error()})
	}

	argonRejects := []Obj{}
	for _, c := range []struct {
		name string
		p    Argon2Params
	}{
		{"memory below 8 MiB", Argon2Params{MemoryKiB: Argon2MinMemoryKiB - 1, Passes: 3, Parallelism: 1}},
		{"memory above 1 GiB", Argon2Params{MemoryKiB: Argon2MaxMemoryKiB + 1, Passes: 3, Parallelism: 1}},
		{"16 GiB", Argon2Params{MemoryKiB: 16 << 20, Passes: 3, Parallelism: 1}},
		{"no pass", Argon2Params{MemoryKiB: 256 << 10, Passes: 0, Parallelism: 1}},
		{"17 passes", Argon2Params{MemoryKiB: 256 << 10, Passes: 17, Parallelism: 1}},
		{"5 threads", Argon2Params{MemoryKiB: 256 << 10, Passes: 3, Parallelism: 5}},
	} {
		must(!ValidArgon2(c.p), "argon reject "+c.name)
		argonRejects = append(argonRejects, Obj{"name": c.name, "memory_kib": uint64(c.p.MemoryKiB),
			"passes": uint64(c.p.Passes), "parallelism": uint64(c.p.Parallelism), "error": ErrArgon2Bounds.Error()})
	}

	return Obj{
		"format": "lnbridge-unlock-vectors-v1",
		"note":   Note,
		"kem":    "DHKEM(P-256, HKDF-SHA256)", "kdf": "HKDF-SHA256", "aead": "AES-256-GCM",
		"gate_version":        GateVersion,
		"root_key_hex":        Hex(rootKey),
		"argon2id_default":    Obj{"memory_kib": uint64(DefaultArgon2.MemoryKiB), "passes": uint64(DefaultArgon2.Passes), "parallelism": uint64(DefaultArgon2.Parallelism), "salt_bytes": Argon2SaltBytes, "output_bytes": 32, "version": 19},
		"argon2id_bounds":     Obj{"memory_kib_min": Argon2MinMemoryKiB, "memory_kib_max": Argon2MaxMemoryKiB, "passes_min": Argon2MinPasses, "passes_max": Argon2MaxPasses, "parallelism_min": 1, "parallelism_max": Argon2MaxThreads},
		"argon2id_rejections": argonRejects,
		"passphrase_slots":    passCases,
		"slots":               slots,
		"kind_separation":     sep,
		"inherited_device_slot": Obj{
			"note":           "ln-connector's published known answer (spec/vectors/unlock-slots.json, device_slot). Bridge derives device slots unchanged.",
			"connector_id":   "123e4567-e89b-42d3-a456-426614174000",
			"slot_id":        "7c8d9e0f-1a2b-4c3d-8e4f-5a6b7c8d9e0f",
			"credential_hex": strings.Repeat("91", 32),
			"seed_hex":       Hex(inh.Seed),
			"public_key_hex": Hex(inh.Public),
		},
		"root_wrappers": wrappers,
		"storage_keys": []Obj{
			{"storage_key_epoch": epoch, "key_hex": Hex(StorageKey(rootKey, connectorID, epoch))},
			{"storage_key_epoch": epoch + 1, "key_hex": Hex(StorageKey(rootKey, connectorID, epoch+1))},
		},
		"recovery_code": Obj{
			"key_hex":    Hex(recoveryKey),
			"checksum":   RecoveryCheck(recoveryKey),
			"text":       recText,
			"variants":   recVariants,
			"rejections": recRejects,
		},
		"generated_passphrase": Obj{
			"random_hex": Hex(genRandom),
			"text":       generated,
		},
		"chosen_passphrase_rejections": chosenRejects,
	}
}

// ---- sync

func theChallenge() Challenge {
	return Challenge{ConnectorID: connectorID, RecipientID: recipientID, UnlockSlotID: deviceSlotID, Epoch: epoch,
		BootID: seq(0x11, 32), ChallengeID: seq(0x22, 32), Nonce: seq(0x33, 32), PublicKey: PublicP256(challengePri),
		ExpiresAt: expiresAt}
}

func syncVectors() Obj {
	c := theChallenge()
	doc := c.Doc()
	inner := ChallengeInner(doc)
	envelope := SignDocument(bridgeKey(), inner)
	st := PhoneState{BridgeKey: pubOf(bridgeKey()), ConnectorID: connectorID, RecipientID: recipientID,
		UnlockSlotID: deviceSlotID, HighestEpoch: epoch}
	now := expiresAt.Add(-60 * time.Second)
	got, err := CheckChallenge(st, envelope, now)
	must(err == nil && bytes.Equal(got.Doc(), doc), "challenge accepted")

	resign := func(d []byte) []byte { return SignDocument(bridgeKey(), ChallengeInner(d)) }
	alt := func(f func(*Challenge)) []byte { x := c; f(&x); return resign(x.Doc()) }
	reordered := strings.Replace(string(doc), `"unseal_protocol":"ln-unseal","unseal_version":1`, `"unseal_version":1,"unseal_protocol":"ln-unseal"`, 1)
	chRejects := []Obj{}
	for _, cs := range []struct {
		name     string
		envelope []byte
		state    PhoneState
		now      time.Time
	}{
		{"signed by another key", SignDocument(otherKey(), inner), st, now},
		{"one bit of the signature changed", flipSig(envelope), st, now},
		{"challenge key changed, signature kept", swapBody(envelope, ChallengeInner(func() []byte { x := c; x.PublicKey = PublicP256(seq(0x90, 32)); return x.Doc() }())), st, now},
		{"the bare challenge, unsigned (ln-connector's form)", doc, st, now},
		{"a pairing answer offered as a challenge", SignDocument(bridgeKey(), Canon(Obj{"kind": KindPair, "v": 1})), st, now},
		{"members of the challenge in another order", resign([]byte(reordered)), st, now},
		{"challenge key off the curve", alt(func(x *Challenge) { x.PublicKey = append([]byte{4}, seq(1, 64)...) }), st, now},
		{"another recipient", alt(func(x *Challenge) { x.RecipientID = "c1c2c3c4-c5c6-47c8-89ca-cbcccdcecfd0" }), st, now},
		{"another installation", alt(func(x *Challenge) { x.ConnectorID = "b1b2b3b4-b5b6-47b8-89ba-bbbcbdbebfc0" }), st, now},
		{"an epoch below the highest the phone has seen", envelope, PhoneState{BridgeKey: st.BridgeKey, ConnectorID: connectorID, RecipientID: recipientID, UnlockSlotID: deviceSlotID, HighestEpoch: epoch + 1}, now},
		{"expired", envelope, st, expiresAt},
	} {
		_, err := CheckChallenge(cs.state, cs.envelope, cs.now)
		must(err != nil, "challenge reject "+cs.name)
		chRejects = append(chRejects, Obj{"name": cs.name, "envelope": string(cs.envelope), "highest_epoch": cs.state.HighestEpoch,
			"now": RFC3339(cs.now), "error": errName(err)})
	}

	// The sealed request.
	aad := c.UnsealAAD()
	plain := UnsealPlaintext(unlockCred)
	must(len(aad) == 188 && len(plain) == 109, "unseal sizes")
	enc, ct := Seal(rnd(0xa1), c.PublicKey, InfoUnsealReq, aad, plain)
	reqDoc := c.RequestDoc(enc, ct)
	_, err = ParseOrdered(reqDoc, MaxUnsealRequest, RequestKeys)
	must(err == nil, "request doc parses")
	p, ok := Open(challengePri, InfoUnsealReq, aad, enc, ct)
	must(ok && bytes.Equal(p, plain), "request opens")
	body := SyncBody(appVersion, reqDoc)
	must(len(body) <= MaxSyncBody, "sync body size")

	msg := PhoneMessage("sync", connectorID, recipientID, idempotencyKey, body)
	sig := PhoneSign(phoneSignPri, msg)
	pub := PublicP256(phoneSignPri)
	must(PhoneVerify(pub, msg, sig), "sync signature")
	must(PhoneVerify(pub, msg, HighS(sig)), "high s verifies")
	der := PhoneSignDER(phoneSignPri, msg)
	must(!PhoneVerify(pub, msg, der), "der refused")
	sigRejects := []Obj{}
	for _, cs := range []struct {
		name, sig string
		msg       []byte
	}{
		{"DER instead of raw r || s", B64(der), msg},
		{"signature for another idempotency key", B64(sig), PhoneMessage("sync", connectorID, recipientID, "0b0c0d0e-0f10-4112-9314-151617181921", body)},
		{"signature for another operation", B64(sig), PhoneMessage("ack", connectorID, recipientID, idempotencyKey, body)},
		{"signature for another body", B64(sig), PhoneMessage("sync", connectorID, recipientID, idempotencyKey, append(append([]byte{}, body...), ' '))},
		{"one bit changed", B64(func() []byte { b := append([]byte{}, sig...); b[0] ^= 1; return b }()), msg},
	} {
		raw, _ := UnB64Any(cs.sig)
		must(!PhoneVerify(pub, cs.msg, raw), "sig reject "+cs.name)
		sigRejects = append(sigRejects, Obj{"name": cs.name, "signature": cs.sig, "message_hex": Hex(cs.msg), "error": "unauthorized"})
	}

	plainRejects := []Obj{}
	for _, cs := range []struct{ name, text string }{
		{"an acknowledgement in the list", `{"v":1,"device_unlock_credential":"` + B64(unlockCred) + `","acknowledged_export_ids":["` + exportIDs[0] + `"]}`},
		{"members in another order", `{"device_unlock_credential":"` + B64(unlockCred) + `","v":1,"acknowledged_export_ids":[]}`},
		{"white space", `{"v":1, "device_unlock_credential":"` + B64(unlockCred) + `","acknowledged_export_ids":[]}`},
		{"the list missing", `{"v":1,"device_unlock_credential":"` + B64(unlockCred) + `"}`},
		{"version 2", `{"v":2,"device_unlock_credential":"` + B64(unlockCred) + `","acknowledged_export_ids":[]}`},
	} {
		must(cs.text != string(UnsealPlaintext(unlockCred)), "plaintext differs")
		plainRejects = append(plainRejects, Obj{"name": cs.name, "plaintext": cs.text, "error": "unauthorized"})
	}

	bodyRejects := []Obj{}
	for _, cs := range []struct{ name, body string }{
		{"empty app version", string(SyncBody("", reqDoc))},
		{"app version of 65 bytes", strings.Replace(string(body), appVersion, strings.Repeat("9", 65), 1)},
		{"request with padding", strings.Replace(string(body), `"}`, `="}`, 1)},
		{"members in another order", `{"request":"` + B64(reqDoc) + `","app_version":"` + appVersion + `"}`},
		{"the request as an object", `{"app_version":"` + appVersion + `","request":` + string(reqDoc) + `}`},
	} {
		o, err := ParseCanonical([]byte(cs.body), MaxSyncBody)
		ok := err == nil && Members(o, "app_version", "request")
		if ok {
			av, _ := Str(o, "app_version")
			rq, _ := Str(o, "request")
			_, okR := UnB64Any(rq)
			ok = ValidAppVersion(av) && okR
		}
		must(!ok, "body reject "+cs.name)
		bodyRejects = append(bodyRejects, Obj{"name": cs.name, "body": cs.body, "error": "invalid_request"})
	}

	accepted := AcceptedBody(jobID, expiresAt.Add(-60*time.Second).Add(ProcessingLimit))
	terminal := RFC3339(expiresAt.Add(3 * time.Minute))
	statuses := []Obj{}
	for _, s := range []struct {
		name, state, class string
		delivery, term     any
	}{
		{"queued", "queued", "none", nil, nil},
		{"running", "running", "none", nil, nil},
		{"delivery ready", "delivery_ready", "none", deliveryID, terminal},
		{"delivery ready, a bank needs attention", "delivery_ready", "bank_attention_required", deliveryID, terminal},
		{"delivery ready, the day's bank contacts used up", "delivery_ready", "bridge_rate_limited", deliveryID, terminal},
		{"nothing new", "no_changes", "none", nil, terminal},
		{"a delivery is still open", "failed", "delivery_open", nil, terminal},
		{"not enough disk space", "failed", "disk_full", nil, terminal},
		{"a rotation is owed", "failed", "rotation_owed", nil, terminal},
		{"builds paused after a reject that named nothing", "failed", "builds_paused", nil, terminal},
		{"the outbox is newer than the database", "failed", "restored_copy", nil, terminal},
		{"the vault process stopped", "failed", "interrupted", nil, terminal},
		{"internal error", "failed", "internal", nil, terminal},
	} {
		b := StatusBody(jobID, s.state, s.class, s.delivery, s.term)
		must(CheckStatus(b) == nil, "status "+s.name)
		statuses = append(statuses, Obj{"name": s.name, "body": string(b)})
	}
	statusRejects := []Obj{}
	good := string(StatusBody(jobID, "delivery_ready", "none", deliveryID, terminal))
	for _, s := range []struct{ name, body string }{
		{"delivery ready without a delivery", string(StatusBody(jobID, "delivery_ready", "none", nil, terminal))},
		{"failed without a class", string(StatusBody(jobID, "failed", "none", nil, terminal))},
		{"terminal without a time", string(StatusBody(jobID, "no_changes", "none", nil, nil))},
		{"running with a time", string(StatusBody(jobID, "running", "none", nil, terminal))},
		{"a class that can't ride on a delivery", string(StatusBody(jobID, "delivery_ready", "disk_full", deliveryID, terminal))},
		{"the wrong action for the class", strings.Replace(string(StatusBody(jobID, "failed", "disk_full", nil, terminal)), "free_disk_space", "retry_later", 1)},
		{"an unknown state", strings.Replace(good, "delivery_ready", "export_ready", 1)},
		{"delivery omitted instead of null", strings.Replace(string(StatusBody(jobID, "no_changes", "none", nil, terminal)), `"delivery_id":null,`, ``, 1)},
	} {
		must(CheckStatus([]byte(s.body)) != nil, "status reject "+s.name)
		statusRejects = append(statusRejects, Obj{"name": s.name, "body": s.body, "error": ErrStatus.Error()})
	}

	selections := []Obj{}
	for _, seen := range [][]string{
		{"provider_unavailable", "bank_attention_required"},
		{"bridge_rate_limited", "fetch_incomplete"},
		{"interrupted", "internal"},
		{"delivery_open", "disk_full"},
		{},
	} {
		selections = append(selections, Obj{"seen": seen, "selected": Select(seen)})
	}

	errs := []Obj{}
	for _, e := range APIErrors {
		errs = append(errs, Obj{"code": e.Code, "status": e.Status, "body": string(Canon(Obj{"error": e.Code}))})
	}

	return Obj{
		"format": "lnbridge-sync-vectors-v1",
		"note":   Note,
		"inputs": Obj{
			"bridge_seed_hex":             Hex(bridgeSeed),
			"bridge_public_key":           B64(pubOf(bridgeKey())),
			"other_seed_hex":              Hex(otherSeed),
			"challenge_private_hex":       Hex(challengePri),
			"phone_signing_private_hex":   Hex(phoneSignPri),
			"phone_signing_public_key":    B64(pub),
			"device_unlock_credential":    B64(unlockCred),
			"connector_id":                connectorID,
			"recipient_id":                recipientID,
			"unlock_slot_id":              deviceSlotID,
			"storage_key_epoch":           epoch,
			"app_version":                 appVersion,
			"idempotency_key":             idempotencyKey,
			"now":                         RFC3339(now),
			"request_hpke_randomness_hex": Hex(seq(0xa1, 32)),
		},
		"challenge": Obj{
			"doc":        string(doc),
			"inner":      string(inner),
			"envelope":   string(envelope),
			"rejections": chRejects,
		},
		"request": Obj{
			"aad_hex":              Hex(aad),
			"plaintext":            string(plain),
			"encapsulated_key":     B64(enc),
			"ciphertext":           B64(ct),
			"doc":                  string(reqDoc),
			"plaintext_rejections": plainRejects,
		},
		"body": Obj{
			"text":       string(body),
			"sha256":     B64(SHA256(body)),
			"rejections": bodyRejects,
		},
		"signature": Obj{
			"message_hex":      Hex(msg),
			"signature":        B64(sig),
			"signature_high_s": B64(HighS(sig)),
			"rejections":       sigRejects,
		},
		"accepted":          string(accepted),
		"statuses":          statuses,
		"status_rejections": statusRejects,
		"vocabulary": Obj{
			"state":           JobStates,
			"failure_class":   FailureClasses,
			"action":          Actions,
			"action_for":      actionForObj(),
			"precedence":      Precedence,
			"warning_classes": WarningClasses,
			"selections":      selections,
		},
		"errors": errs,
	}
}

func actionForObj() Obj {
	o := Obj{}
	for k, v := range ActionFor {
		o[k] = v
	}
	return o
}

// ---- outbox

func batchesFor(ids []string, from uint64, count uint64) []Batch {
	var out []Batch
	for n := from; n <= count; n++ {
		id := ids[n-1]
		out = append(out, Batch{ExportID: id, Number: n, SHA256: SHA256([]byte(id)), Size: 4096 + n})
	}
	return out
}

func outboxVectors() Obj {
	bank := pubOf(bankKey())
	mk := func(version uint64, delivery string, ids []string, from, count uint64) Manifest {
		m := Manifest{ConnectorID: connectorID, RecipientID: recipientID, Version: version, DeliveryID: delivery}
		if delivery != "" {
			m.BatchCount = count
			m.Batches = batchesFor(ids, from, count)
		}
		return m
	}
	manifests := map[string]Manifest{
		"A": mk(1, "", nil, 0, 0),
		"B": mk(2, deliveryID, exportIDs, 1, 3),
		"C": mk(3, deliveryID, exportIDs, 2, 3),
		"D": mk(4, deliveryID, exportIDs, 3, 3),
		"E": mk(5, "", nil, 0, 0),
		"F": mk(6, delivery2ID, export2IDs, 1, 2),
		"G": mk(3, deliveryID, exportIDs, 3, 3),
		"J": mk(7, delivery2ID, export2IDs, 2, 2),
	}
	envs := map[string][]byte{}
	mList := []Obj{}
	for _, name := range []string{"A", "B", "C", "D", "E", "F", "G", "J"} {
		m := manifests[name]
		inner := m.Inner()
		envs[name] = SignDocument(bankKey(), inner)
		in, _, err := OpenDocument(bank, envs[name], KindManifest)
		must(err == nil, "manifest "+name)
		back, err := ParseManifest(in)
		must(err == nil && bytes.Equal(back.Inner(), inner), "manifest round trip "+name)
		mList = append(mList, Obj{"name": name, "inner": string(inner), "envelope": string(envs[name])})
	}
	envs["H"] = SignDocument(bridgeKey(), manifests["B"].Inner())
	foreign := manifests["B"]
	foreign.RecipientID = "c1c2c3c4-c5c6-47c8-89ca-cbcccdcecfd0"
	envs["I"] = SignDocument(bankKey(), foreign.Inner())
	mList = append(mList,
		Obj{"name": "H", "note": "B signed with the bridge key instead of the bank-data key", "envelope": string(envs["H"])},
		Obj{"name": "I", "note": "B for another pairing", "inner": string(foreign.Inner()), "envelope": string(envs["I"])})

	malformed := []Obj{}
	b := manifests["B"]
	for _, cs := range []struct {
		name  string
		inner []byte
	}{
		{"a gap inside the list", func() []byte { x := b; x.Batches = []Batch{b.Batches[0], b.Batches[2]}; return x.Inner() }()},
		{"the list does not reach the last batch", func() []byte { x := b; x.Batches = b.Batches[:2]; return x.Inner() }()},
		{"the same export twice", func() []byte {
			x := b
			x.Batches = append([]Batch{}, b.Batches...)
			x.Batches[1].ExportID = x.Batches[0].ExportID
			return x.Inner()
		}()},
		{"no delivery but a batch", []byte(strings.Replace(string(b.Inner()), `"delivery_id":"`+deliveryID+`"`, `"delivery_id":null`, 1))},
		{"a file smaller than an empty envelope", func() []byte {
			x := b
			x.Batches = append([]Batch{}, b.Batches...)
			x.Batches[0].Size = MinLnxFile - 1
			return x.Inner()
		}()},
		{"version 0", func() []byte { x := b; x.Version = 0; return x.Inner() }()},
		{"more than 256 batches", func() []byte { x := b; x.BatchCount = MaxBatches + 1; x.Batches = nil; return x.Inner() }()},
	} {
		env := SignDocument(bankKey(), cs.inner)
		r := CheckManifest(bank, connectorID, recipientID, PhoneOutbox{}, env, false)
		must(r.Verdict == VerdictRefuseInvalid, "manifest malformed "+cs.name)
		malformed = append(malformed, Obj{"name": cs.name, "envelope": string(env), "verdict": r.Verdict})
	}

	type st struct {
		version   uint64
		manifest  string
		delivery  string
		committed uint64
		rejected  uint64
	}
	phone := []Obj{}
	for _, cs := range []struct {
		name     string
		state    st
		response string // a manifest name, or "404"
	}{
		{"nothing seen, 404", st{}, "404"},
		{"nothing seen, an empty manifest", st{}, "A"},
		{"one seen, then 404", st{1, "A", "", 0, 0}, "404"},
		{"the same version, the same bytes", st{1, "A", "", 0, 0}, "A"},
		{"a lower version", st{2, "B", deliveryID, 0, 0}, "A"},
		{"a new delivery", st{1, "A", "", 0, 0}, "B"},
		{"batch 1 committed, its acknowledgement not applied yet", st{2, "B", deliveryID, 1, 0}, "B"},
		{"batch 1 applied", st{2, "B", deliveryID, 1, 0}, "C"},
		{"batch 2 committed, acknowledgement lost", st{3, "C", deliveryID, 2, 0}, "C"},
		{"the list begins after a batch the phone never committed", st{2, "B", deliveryID, 0, 0}, "D"},
		{"the same version with other bytes", st{3, "C", deliveryID, 1, 0}, "G"},
		{"all settled", st{4, "D", deliveryID, 3, 0}, "E"},
		{"a delivery voided after a reject, and a new one", st{4, "D", deliveryID, 1, 0}, "F"},
		{"a new delivery that begins at batch 2", st{5, "E", "", 0, 0}, "J"},
		{"signed with the bridge key", st{1, "A", "", 0, 0}, "H"},
		{"another pairing", st{1, "A", "", 0, 0}, "I"},
		{"batch 2 rejected, the reject not applied yet", st{3, "C", deliveryID, 1, 2}, "C"},
		{"batch 1 committed, its acknowledgement and the reject of batch 2 not applied yet", st{2, "B", deliveryID, 1, 2}, "B"},
		{"batch 2 rejected, then the reject applied", st{3, "C", deliveryID, 1, 2}, "E"},
	} {
		var inner []byte
		if cs.state.manifest != "" {
			inner = manifests[cs.state.manifest].Inner()
		}
		ps := PhoneOutbox{HighestVersion: cs.state.version, HighestInner: inner, DeliveryID: cs.state.delivery,
			Committed: cs.state.committed, Rejected: cs.state.rejected}
		r := CheckManifest(bank, connectorID, recipientID, ps, envs[cs.response], cs.response == "404")
		var sd any
		if cs.state.delivery != "" {
			sd = cs.state.delivery
		}
		var sm any
		if cs.state.manifest != "" {
			sm = cs.state.manifest
		}
		phone = append(phone, Obj{"name": cs.name,
			"state": Obj{"highest_version": cs.state.version, "highest_manifest": sm, "delivery_id": sd,
				"committed": cs.state.committed, "rejected": cs.state.rejected},
			"response": cs.response, "verdict": r.Verdict, "reacknowledge": nums(r.Reack), "reject_again": nums(r.Rereject),
			"import": nums(r.Import)})
	}

	// Acknowledgement and reject.
	ack := AckBody(deliveryID, exportIDs[0], 1)
	ackMsg := PhoneMessage("ack", connectorID, recipientID, "", ack)
	ackSig := PhoneSign(phoneSignPri, ackMsg)
	pub := PublicP256(phoneSignPri)
	must(PhoneVerify(pub, ackMsg, ackSig), "ack sig")
	named := RejectBody(appVersion, deliveryID, exportIDs[1], 2, "decode.account_name_empty",
		[]string{"0a1b2c3d-4e5f-4a6b-8c7d-8e9fa0b1c2d3"},
		[]string{"0f" + strings.Repeat("1e", 31), "a0" + strings.Repeat("b1", 31)})
	namedMsg := PhoneMessage("reject", connectorID, recipientID, "", named)
	namedSig := PhoneSign(phoneSignPri, namedMsg)
	unnamed := RejectBody(appVersion, deliveryID, exportIDs[1], 2, "decode.unknown", []string{}, []string{})
	unnamedMsg := PhoneMessage("reject", connectorID, recipientID, "", unnamed)
	unnamedSig := PhoneSign(phoneSignPri, unnamedMsg)
	for _, c := range []struct {
		reject bool
		path   string
		body   []byte
	}{{false, exportIDs[0], ack}, {true, exportIDs[1], named}, {true, exportIDs[1], unnamed}} {
		_, code := CheckStatement(c.reject, c.path, c.body)
		must(code == "", "statement accepted")
	}
	must(PhoneVerify(pub, namedMsg, namedSig) && PhoneVerify(pub, unnamedMsg, unnamedSig), "reject sigs")

	stRejects := []Obj{}
	nb := string(named)
	for _, cs := range []struct {
		name   string
		reject bool
		path   string
		body   string
	}{
		{"path names another export", false, exportIDs[1], string(ack)},
		{"batch number 0", false, exportIDs[0], string(AckBody(deliveryID, exportIDs[0], 0))},
		{"an acknowledgement on the reject route", true, exportIDs[0], string(ack)},
		{"a reject on the acknowledgement route", false, exportIDs[1], nb},
		{"white space", false, exportIDs[0], strings.Replace(string(ack), `,"export_id"`, `, "export_id"`, 1)},
		{"accounts out of order", true, exportIDs[1], string(RejectBody(appVersion, deliveryID, exportIDs[1], 2, "decode.x", []string{"0b0b0b0b-0b0b-4b0b-8b0b-0b0b0b0b0b0b", "0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a"}, []string{}))},
		{"a row twice", true, exportIDs[1], string(RejectBody(appVersion, deliveryID, exportIDs[1], 2, "decode.x", []string{}, []string{strings.Repeat("ab", 32), strings.Repeat("ab", 32)}))},
		{"a row digest in upper case", true, exportIDs[1], string(RejectBody(appVersion, deliveryID, exportIDs[1], 2, "decode.x", []string{}, []string{strings.Repeat("AB", 32)}))},
		{"a reason in upper case", true, exportIDs[1], string(RejectBody(appVersion, deliveryID, exportIDs[1], 2, "Decode", []string{}, []string{}))},
		{"no app version", true, exportIDs[1], strings.Replace(nb, `"app_version":"`+appVersion+`",`, ``, 1)},
	} {
		_, code := CheckStatement(cs.reject, cs.path, []byte(cs.body))
		must(code != "", "statement reject "+cs.name)
		route := "ack"
		if cs.reject {
			route = "reject"
		}
		stRejects = append(stRejects, Obj{"name": cs.name, "route": route, "path_export_id": cs.path, "body": cs.body, "error": code})
	}

	frontCases := []Obj{}
	c := manifests["C"] // batches 2 and 3 wait; batch 1 is applied
	acked2, rejected2 := map[uint64]string{2: StoredAck}, map[uint64]string{2: StoredReject}
	rej := func(id string, n uint64) []byte {
		return RejectBody(appVersion, deliveryID, id, n, "decode.unknown", []string{}, []string{})
	}
	for _, cs := range []struct {
		name     string
		manifest *Manifest
		stored   map[uint64]string
		body     []byte
	}{
		{"the next batch", &c, nil, AckBody(deliveryID, exportIDs[1], 2)},
		{"a batch after the next", &c, nil, AckBody(deliveryID, exportIDs[2], 3)},
		{"after the next is acknowledged", &c, acked2, AckBody(deliveryID, exportIDs[2], 3)},
		{"stored already", &c, acked2, AckBody(deliveryID, exportIDs[1], 2)},
		{"applied already, so no longer listed", &c, nil, AckBody(deliveryID, exportIDs[0], 1)},
		{"an export this phone never had", &c, nil, AckBody(delivery2ID, export2IDs[0], 1)},
		{"listed, but under another number", &c, nil, AckBody(deliveryID, exportIDs[1], 3)},
		{"a reject of the next batch", &c, nil, rej(exportIDs[1], 2)},
		{"the same reject again", &c, rejected2, rej(exportIDs[1], 2)},
		{"an acknowledgement of a batch whose reject is stored", &c, rejected2, AckBody(deliveryID, exportIDs[1], 2)},
		{"an acknowledgement after a stored reject", &c, rejected2, AckBody(deliveryID, exportIDs[2], 3)},
		{"a reject after a stored reject", &c, rejected2, rej(exportIDs[2], 3)},
		{"no manifest written yet, as after a restore", nil, nil, AckBody(deliveryID, exportIDs[1], 2)},
	} {
		reject := strings.Contains(string(cs.body), ProtocolReject)
		var path string
		o, _ := ParseCanonical(cs.body, MaxRejectBody)
		path, _ = Str(o, "export_id")
		s, code := CheckStatement(reject, path, cs.body)
		must(code == "", "front case parses "+cs.name)
		var mName any
		if cs.manifest != nil {
			mName = "C"
		}
		stored := []any{}
		for _, n := range []uint64{1, 2, 3} {
			if k, ok := cs.stored[n]; ok {
				stored = append(stored, Obj{"kind": k, "number": n})
			}
		}
		frontCases = append(frontCases, Obj{"name": cs.name, "manifest": mName, "stored": stored,
			"body": string(cs.body), "answer": FrontStatement(cs.manifest, cs.stored, s)})
	}

	return Obj{
		"format": "lnbridge-outbox-vectors-v1",
		"note":   Note,
		"inputs": Obj{
			"bank_seed_hex":             Hex(bankSeed),
			"bank_public_key":           B64(bank),
			"bridge_seed_hex":           Hex(bridgeSeed),
			"phone_signing_private_hex": Hex(phoneSignPri),
			"phone_signing_public_key":  B64(pub),
			"connector_id":              connectorID,
			"recipient_id":              recipientID,
			"app_version":               appVersion,
		},
		"limits": Obj{
			"batch_payload_bytes": MaxBatchBytes, "batch_rows": MaxBatchRows, "overlap_rows": MaxOverlapRows,
			"context_rows":         MaxContextRows,
			"batches_per_delivery": MaxBatches, "lnx_file_min": MinLnxFile, "lnx_file_max": MaxLnxFile,
			"ack_body": MaxAckBody, "reject_body": MaxRejectBody, "named_accounts": MaxNamedAccount,
			"named_rows": MaxNamedRows, "reason": MaxReason,
		},
		"manifests":            mList,
		"manifest_rejections":  malformed,
		"phone_manifest_cases": phone,
		"acknowledgement": Obj{
			"body": string(ack), "message_hex": Hex(ackMsg), "signature": B64(ackSig),
		},
		"reject_named": Obj{
			"body": nb, "message_hex": Hex(namedMsg), "signature": B64(namedSig),
		},
		"reject_unnamed": Obj{
			"body": string(unnamed), "message_hex": Hex(unnamedMsg), "signature": B64(unnamedSig),
		},
		"statement_rejections": stRejects,
		"front_cases":          frontCases,
	}
}

func nums(xs []uint64) []any {
	out := make([]any, 0, len(xs))
	for _, x := range xs {
		out = append(out, x)
	}
	return out
}
