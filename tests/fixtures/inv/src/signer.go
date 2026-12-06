package signer
import ("crypto/ecdsa"; "crypto/elliptic"; "crypto/rand")
func New() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }
