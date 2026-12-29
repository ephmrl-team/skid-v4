package identity

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/dh/x448"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign/ed448"
	"github.com/ephmrl-team/skid-v4/internal/crypto"
	"github.com/ephmrl-team/skid-v4/pkg/protocol"
	"github.com/mr-tron/base58/base58"
	"github.com/tink-crypto/tink-go/v2/subtle/random"
	"github.com/vmihailenco/msgpack/v5"
)

const (
	derivationAuthLookupID = "skid:auth:lookup_id"
	derivationRecoveryKey  = "skid:encryption:recovery_key"
)

type PublicKeys struct {
	MlKem768 []byte `json:"ml_kem768_public_key"`
	X448     []byte `json:"x448_public_key"`
	Ed448    []byte `json:"ed448_public_key"`
}

type SecretKeys struct {
	SyncSeed []byte
	MlKem768 []byte
	X448     []byte
	Ed448    []byte
}

type EncryptedSecretKeys struct {
	Version    []byte `json:"version"`
	Ciphertext []byte `json:"ciphertext"`
	Nonce      []byte `json:"nonce"`
	Salt       []byte `json:"salt"`
	Signature  []byte `json:"signature"`
}

type User struct {
	ID         string     `json:"id"`
	PublicKeys PublicKeys `json:"public_keys"`
}

func (u *User) Validate() error {
	if u == nil {
		return errors.New("user cannot be nil")
	}
	if u.ID == "" {
		return errors.New("user ID cannot be empty")
	}
	if len(u.PublicKeys.Ed448) != ed448.PublicKeySize {
		return errors.New("invalid Ed448 public key size: must be exactly 57 bytes")
	}
	if len(u.PublicKeys.X448) != x448.Size {
		return errors.New("invalid X448 public key size: must be exactly 56 bytes")
	}
	if len(u.PublicKeys.MlKem768) != mlkem768.PublicKeySize {
		return errors.New("invalid ML-KEM-768 public key size: must be exactly 1184 bytes")
	}
	if u.ID != GenerateUserID(u.PublicKeys.Ed448, u.PublicKeys.X448, u.PublicKeys.MlKem768) {
		return errors.New("user ID does not match public keys")
	}
	return nil
}

func (s *SecretKeys) Wipe() {
	if s == nil {
		return
	}

	crypto.Zero(s.MlKem768)
	crypto.Zero(s.X448)
	crypto.Zero(s.Ed448)
}

func (s *SecretKeys) Pack() ([]byte, error) {
	return msgpack.Marshal(s)
}

func (s *SecretKeys) Validate(user *User) error {
	if s == nil {
		return errors.New("secret keys cannot be nil")
	}
	if user == nil {
		return errors.New("user cannot be nil")
	}
	if err := user.Validate(); err != nil {
		return err
	}
	if len(s.MlKem768) != mlkem768.PrivateKeySize ||
		len(s.X448) != x448.Size ||
		len(s.Ed448) != ed448.PrivateKeySize ||
		len(s.SyncSeed) != 32 {
		return errors.New("invalid secret key length")
	}

	edPriv := ed448.NewKeyFromSeed(s.Ed448[:ed448.SeedSize])
	edPub := edPriv.Public().(ed448.PublicKey)
	if !bytes.Equal(edPub, user.PublicKeys.Ed448) || !bytes.Equal(edPriv, s.Ed448) {
		crypto.Zero(edPriv)
		return errors.New("Ed448 secret key does not match user")
	}
	crypto.Zero(edPriv)

	xPub, err := crypto.DeriveX448PublicKey(s.X448)
	if err != nil {
		return err
	}
	if !bytes.Equal(xPub, user.PublicKeys.X448) {
		return errors.New("X448 secret key does not match user")
	}

	var mlPriv mlkem768.PrivateKey
	if err := mlPriv.Unpack(s.MlKem768); err != nil {
		return errors.New("invalid ML-KEM-768 secret key")
	}
	mlPub, err := mlPriv.Public().MarshalBinary()
	if err != nil {
		return err
	}
	if !bytes.Equal(mlPub, user.PublicKeys.MlKem768) {
		return errors.New("ML-KEM-768 secret key does not match user")
	}
	return nil
}

func Unpack(packed []byte) (*SecretKeys, error) {
	var s SecretKeys
	err := msgpack.Unmarshal(packed, &s)
	return &s, err
}

func DeriveAuthLookupID(authKey []byte) string {
	return base58.Encode(crypto.DeriveAuthLookupID(authKey))
}

func GenerateUserID(edPK, ecdhPK, mlkemPK []byte) string {
	truncatedHash := crypto.HashPublicKeys(edPK, ecdhPK, mlkemPK)

	return base58.Encode(truncatedHash)
}

func GenerateIdentity() (*User, *SecretKeys, []byte, []byte, []byte, []byte, string, error) {
	var err error

	var mlKem768Secret, x448Secret, ed448Secret []byte
	var rawRecoveryKey, recoveryKey, authKey, masterKey, syncSeed []byte

	defer func() {
		if err != nil {
			crypto.Zero(mlKem768Secret)
			crypto.Zero(x448Secret)
			crypto.Zero(ed448Secret)

			crypto.Zero(rawRecoveryKey)
			crypto.Zero(recoveryKey)
			crypto.Zero(authKey)
			crypto.Zero(masterKey)
			crypto.Zero(syncSeed)
		}
	}()

	rawRecoveryKey = random.GetRandomBytes(16)

	authKey, err = crypto.HKDF(rawRecoveryKey, nil, derivationAuthLookupID, 32)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, "", err
	}
	defer crypto.Zero(authKey)

	lookupID := DeriveAuthLookupID(authKey)

	recoveryKey, err = crypto.HKDF(rawRecoveryKey, nil, derivationRecoveryKey, 32)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, "", err
	}

	masterKey = random.GetRandomBytes(32)

	syncSeed = random.GetRandomBytes(32)

	var mlKem768Public []byte
	mlKem768Public, mlKem768Secret, err = crypto.GenerateMLKEMKeyPair()
	if err != nil {
		return nil, nil, nil, nil, nil, nil, "", err
	}

	var x448Public []byte
	x448Public, x448Secret, err = crypto.GenerateECDHKeyPair()
	if err != nil {
		return nil, nil, nil, nil, nil, nil, "", err
	}

	var ed448Public []byte
	ed448Public, ed448Secret, err = crypto.GenerateEd448KeyPair()
	if err != nil {
		return nil, nil, nil, nil, nil, nil, "", err
	}

	user := &User{
		ID: GenerateUserID(ed448Public, x448Public, mlKem768Public),
		PublicKeys: PublicKeys{
			MlKem768: mlKem768Public,
			X448:     x448Public,
			Ed448:    ed448Public,
		},
	}

	secret := &SecretKeys{
		SyncSeed: syncSeed,
		MlKem768: mlKem768Secret,
		X448:     x448Secret,
		Ed448:    ed448Secret,
	}

	return user, secret, rawRecoveryKey, recoveryKey, masterKey, syncSeed, lookupID, nil
}

func NewSecretKeys(syncSeed, kem, ecdh, ed []byte) (secret *SecretKeys, err error) {
	if len(syncSeed) != 32 {
		return nil, errors.New("invalid sync key size: must be exactly 32 bytes")
	}
	if len(kem) != mlkem768.PrivateKeySize {
		return nil, errors.New("invalid ML-KEM-768 secret key size: must be exactly 2400 bytes")
	}
	if len(ecdh) != x448.Size {
		return nil, errors.New("invalid X448 secret key size: must be exactly 56 bytes")
	}
	if len(ed) != ed448.PrivateKeySize {
		return nil, errors.New("invalid Ed448 secret key size: must be exactly 114 bytes")
	}

	var syncSeedCopy, kemCopy, ecdhCopy, edCopy []byte

	defer func() {
		if err != nil {
			crypto.Zero(syncSeedCopy)
			crypto.Zero(kemCopy)
			crypto.Zero(ecdhCopy)
			crypto.Zero(edCopy)
		}
	}()

	syncSeedCopy = make([]byte, len(syncSeed))
	copy(syncSeedCopy, syncSeed)

	kemCopy = make([]byte, len(kem))
	copy(kemCopy, kem)

	ecdhCopy = make([]byte, len(ecdh))
	copy(ecdhCopy, ecdh)

	edCopy = make([]byte, len(ed))
	copy(edCopy, ed)

	secret = &SecretKeys{
		SyncSeed: syncSeedCopy,
		MlKem768: kemCopy,
		X448:     ecdhCopy,
		Ed448:    edCopy,
	}

	return secret, nil
}

func NewRecoveryKey(rawRecoveryKey []byte) ([]byte, string, error) {
	if len(rawRecoveryKey) != 16 {
		return nil, "", errors.New("invalid recovery key size: must be exactly 16 bytes")
	}

	authKey, err := crypto.HKDF(rawRecoveryKey, nil, derivationAuthLookupID, 32)
	if err != nil {
		return nil, "", err
	}
	defer crypto.Zero(authKey)

	lookupID := DeriveAuthLookupID(authKey)

	recoveryKey, err := crypto.HKDF(rawRecoveryKey, nil, derivationRecoveryKey, 32)
	if err != nil {
		return nil, "", err
	}

	return recoveryKey, lookupID, nil
}

func EncryptSecretKeys(user *User, userSecretKeys *SecretKeys, masterKey []byte) (*EncryptedSecretKeys, error) {
	if user == nil {
		return nil, errors.New("user cannot be nil")
	}
	if userSecretKeys == nil {
		return nil, errors.New("userSecretKeys cannot be nil")
	}
	if len(masterKey) != 32 {
		return nil, errors.New("masterKey must be exactly 32 bytes")
	}
	if err := user.Validate(); err != nil {
		return nil, fmt.Errorf("user: %w", err)
	}
	if err := userSecretKeys.Validate(user); err != nil {
		return nil, err
	}

	var (
		packedSecretKeys []byte
		derivedKey       []byte
		err              error
	)

	defer func() {
		crypto.Zero(packedSecretKeys)
		crypto.Zero(derivedKey)
	}()

	version := protocol.CurrentVersion()

	packedSecretKeys, err = userSecretKeys.Pack()
	if err != nil {
		return nil, err
	}

	salt, err := crypto.RandomBytes(32)
	if err != nil {
		return nil, err
	}

	derivedKey, err = crypto.HKDF(masterKey, salt, version.Label("encryption:master_key"), 32)
	if err != nil {
		return nil, err
	}

	secretKeysAAD := crypto.BuildAAD("secret_keys",
		version,
		user.PublicKeys.MlKem768,
		user.PublicKeys.X448,
		user.PublicKeys.Ed448,
	)

	ciphertext, nonce, err := crypto.Encrypt(derivedKey, packedSecretKeys, secretKeysAAD)
	if err != nil {
		return nil, err
	}

	messageToSign := crypto.ConcatBytes(
		version.Bytes(),
		ciphertext,
		nonce,
		salt,
		user.PublicKeys.MlKem768,
		user.PublicKeys.X448,
		user.PublicKeys.Ed448,
	)

	signature, err := crypto.SignEd448(
		userSecretKeys.Ed448,
		messageToSign,
		version.Label("secret_keys"),
	)
	if err != nil {
		return nil, err
	}

	return &EncryptedSecretKeys{
		Version:    version.Bytes(),
		Ciphertext: ciphertext,
		Nonce:      nonce,
		Salt:       salt,
		Signature:  signature,
	}, nil
}

func DecryptSecretKeys(encryptedSecretKeys *EncryptedSecretKeys, user *User, masterKey []byte) (*SecretKeys, error) {
	if encryptedSecretKeys == nil {
		return nil, errors.New("encryptedSecretKeys cannot be nil")
	}
	if user == nil {
		return nil, errors.New("user cannot be nil")
	}
	if len(masterKey) != 32 {
		return nil, errors.New("masterKey must be exactly 32 bytes")
	}
	if err := user.Validate(); err != nil {
		return nil, fmt.Errorf("user: %w", err)
	}
	if len(encryptedSecretKeys.Version) != 2 ||
		len(encryptedSecretKeys.Nonce) != 12 ||
		len(encryptedSecretKeys.Salt) != 32 ||
		len(encryptedSecretKeys.Signature) != ed448.SignatureSize {
		return nil, errors.New("invalid encrypted secret keys envelope")
	}
	if len(encryptedSecretKeys.Ciphertext) < 16 || len(encryptedSecretKeys.Ciphertext) > 64*1024 {
		return nil, errors.New("invalid encrypted secret keys ciphertext size")
	}

	var (
		derivedKey       []byte
		packedSecretKeys []byte
		err              error
	)

	defer func() {
		crypto.Zero(derivedKey)
		crypto.Zero(packedSecretKeys)
	}()

	version, err := protocol.Parse(encryptedSecretKeys.Version)
	if err != nil {
		return nil, err
	}
	if err := version.Check(); err != nil {
		return nil, err
	}

	signedMessage := crypto.ConcatBytes(
		version.Bytes(),
		encryptedSecretKeys.Ciphertext,
		encryptedSecretKeys.Nonce,
		encryptedSecretKeys.Salt,
		user.PublicKeys.MlKem768,
		user.PublicKeys.X448,
		user.PublicKeys.Ed448,
	)

	var isSignatureValid bool
	isSignatureValid, err = crypto.VerifyEd448(
		user.PublicKeys.Ed448,
		signedMessage,
		encryptedSecretKeys.Signature,
		version.Label("secret_keys"),
	)
	if err != nil {
		return nil, err
	}

	if !isSignatureValid {
		return nil, errors.New("invalid Ed448 signature")
	}

	derivedKey, err = crypto.HKDF(masterKey, encryptedSecretKeys.Salt, version.Label("encryption:master_key"), 32)
	if err != nil {
		return nil, err
	}

	secretKeysAAD := crypto.BuildAAD("secret_keys",
		version,
		user.PublicKeys.MlKem768,
		user.PublicKeys.X448,
		user.PublicKeys.Ed448,
	)

	packedSecretKeys, err = crypto.Decrypt(derivedKey, encryptedSecretKeys.Ciphertext, encryptedSecretKeys.Nonce, secretKeysAAD)
	if err != nil {
		return nil, err
	}

	unpackedSecretKeys, err := Unpack(packedSecretKeys)
	if err != nil {
		return nil, err
	}
	if err := unpackedSecretKeys.Validate(user); err != nil {
		unpackedSecretKeys.Wipe()
		return nil, err
	}

	return unpackedSecretKeys, nil
}
