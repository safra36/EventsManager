package bus

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"testing"
)

// Noise_NNpsk0_25519_AESGCM_SHA256 vector from cacophony.txt (as shipped in snow 0.10.0 tests/vectors)
var vector = struct {
	prologue, psk, initE, respE, hash string
	msgs                              [][2]string // payload, ciphertext
}{
	prologue: "4a6f686e2047616c74",
	psk:      "54686973206973206d7920417573747269616e20706572737065637469766521",
	initE:    "893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a",
	respE:    "bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b",
	hash:     "9f3b1f9afd7767767b5b9d1069844a6154fdbdcc36dfb3e31c0fffc5c973d530",
	msgs: [][2]string{
		{"4c756477696720766f6e204d69736573", "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79447c37a89fc17813788d30df2d59501d6066f5f8aecc3406bbd9829f2d24a531b1"},
		{"4d757272617920526f746862617264", "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f1448088432f29d79368ef9de4e1ae7a362fb05bf0ad668e026bf5714554497b3a720461"},
		{"462e20412e20486179656b", "7c01e898a6201f36aecee532e29cd0b7f8ffa29d3366ad0dce39a6"},
		{"4361726c204d656e676572", "a9ff535aace3db6a1da1a7fb00fe2de2622bb373abad9fb42c00e0"},
		{"4a65616e2d426170746973746520536179", "6cfc49a3e65472edc2d0152abe5ce950170a8a47c959f30bd48b5f0aacf29adbfd"},
		{"457567656e2042f6686d20766f6e2042617765726b", "9bc86e6d974ed21ba04604a94aa68de21677eb409ead070c0cd569b069ee19ba142aa4c1a9"},
	},
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func vectorKey(t *testing.T, s string) *ecdh.PrivateKey {
	k, err := ecdh.X25519().NewPrivateKey(unhex(t, s))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestNoiseCacophonyVector(t *testing.T) {
	v := vector
	pro, psk := unhex(t, v.prologue), unhex(t, v.psk)
	ini := newHandshake(psk, pro, vectorKey(t, v.initE))
	res := newHandshake(psk, pro, vectorKey(t, v.respE))
	m := func(i int) ([]byte, []byte) { return unhex(t, v.msgs[i][0]), unhex(t, v.msgs[i][1]) }

	pay, want := m(0)
	if got := ini.writeM1(pay); !bytes.Equal(got, want) {
		t.Fatalf("m1 = %x", got)
	}
	if got, err := res.readM1(want); err != nil || !bytes.Equal(got, pay) {
		t.Fatal("readM1", err)
	}
	pay, want = m(1)
	if got, err := res.writeM2(pay); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("m2 = %x %v", got, err)
	}
	if got, err := ini.readM2(want); err != nil || !bytes.Equal(got, pay) {
		t.Fatal("readM2", err)
	}
	if !bytes.Equal(ini.ss.h, unhex(t, v.hash)) || !bytes.Equal(res.ss.h, ini.ss.h) {
		t.Fatalf("handshake hash = %x", ini.ss.h)
	}
	iSend, iRecv := ini.ss.split()
	rRecv, rSend := res.ss.split()
	for i := 2; i < len(v.msgs); i++ {
		send, recv := iSend, rRecv
		if i%2 == 1 {
			send, recv = rSend, iRecv
		}
		pay, want := m(i)
		if got := send.seal(nil, nil, pay); !bytes.Equal(got, want) {
			t.Fatalf("msg %d = %x", i, got)
		}
		if got, err := recv.open(nil, nil, want); err != nil || !bytes.Equal(got, pay) {
			t.Fatalf("open %d: %v", i, err)
		}
	}
}
