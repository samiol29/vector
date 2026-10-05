// THROWAWAY: verifies Secure Enclave (CryptoKit) P-256 signatures in Go: X9.63 public key + DER ECDSA over SHA-256(message).
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
)

func main() {
	raw, _ := os.ReadFile(os.Args[1])
	var m map[string]any
	json.Unmarshal(raw, &m)
	pub := func(k string) *ecdsa.PublicKey {
		b, _ := base64.StdEncoding.DecodeString(m[k].(string))
		p, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), b)
		if err != nil {
			panic(err)
		}
		return p
	}
	keys := map[string]*ecdsa.PublicKey{"device": pub("device_pub_x963"), "approval": pub("approval_pub_x963")}
	ok, bad, highS := map[string]int{}, map[string]int{}, 0
	for _, v := range m["vectors"].([]any) {
		e := v.(map[string]any)
		msg, _ := base64.StdEncoding.DecodeString(e["msg"].(string))
		sig, _ := base64.StdEncoding.DecodeString(e["sig_der"].(string))
		h := sha256.Sum256(msg)
		k := e["key"].(string)
		if ecdsa.VerifyASN1(keys[k], h[:], sig) {
			ok[k]++
		} else {
			bad[k]++
		}
		// detect high-S (spec: must be accepted)
		var r, s big.Int
		_ = r
		if len(sig) > 8 {
			// minimal DER parse of s
			i := 2 + 2 + int(sig[3])
			sl := int(sig[i+1])
			s.SetBytes(sig[i+2 : i+2+sl])
			if s.Cmp(new(big.Int).Rsh(elliptic.P256().Params().N, 1)) > 0 {
				highS++
			}
		}
	}
	fmt.Printf("verified ok=%v bad=%v highS_count=%d\n", ok, bad, highS)
}
