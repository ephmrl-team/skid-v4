package identity

import (
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/ephmrl-team/skid-v4/internal/crypto"
	"github.com/ephmrl-team/skid-v4/pkg/protocol"
)

type EncryptedMasterKey struct {
	Version    []byte `json:"version"`
	Ciphertext []byte `json:"ciphertext"`
	Nonce      []byte `json:"nonce"`
	Salt       []byte `json:"salt"`
	Signature  []byte `json:"signature"`
}

func EncryptMasterKey(masterKey []byte, recoveryKey []byte, user *User, userSecretKeys *SecretKeys) (*EncryptedMasterKey, error) {
	if user == nil {
		return nil, errors.New("user cannot be nil")
	}
	if userSecretKeys == nil {
		return nil, errors.New("userSecretKeys cannot be nil")
	}
	if len(masterKey) == 0 {
		return nil, errors.New("masterKey cannot be empty")
	}
	if len(recoveryKey) == 0 {
		return nil, errors.New("recoveryKey cannot be empty")
	}
	if len(userSecretKeys.Ed448) == 0 {
		return nil, errors.New("Ed448 secret key is empty or missing")
	}
	if len(user.PublicKeys.MlKem768) == 0 || len(user.PublicKeys.X448) == 0 || len(user.PublicKeys.Ed448) == 0 {
		return nil, errors.New("user public keys are incomplete")
	}
	if len(masterKey) != 32 {
		return nil, errors.New("masterKey must be exactly 32 bytes")
	}
	if len(recoveryKey) != 32 {
		return nil, errors.New("recoveryKey must be exactly 32 bytes")
	}
	if err := user.Validate(); err != nil {
		return nil, fmt.Errorf("user: %w", err)
	}
	if err := userSecretKeys.Validate(user); err != nil {
		return nil, err
	}

	version := protocol.CurrentVersion()

	salt, err := crypto.RandomBytes(32)
	if err != nil {
		return nil, err
	}

	masterKeyAAD := crypto.BuildAAD("master_key",
		version,
		user.PublicKeys.MlKem768,
		user.PublicKeys.X448,
		user.PublicKeys.Ed448,
	)

	var encryptionKey []byte
	if version != protocol.V4_1 {
		encryptionKey, err = crypto.HKDF(
			recoveryKey,
			salt,
			version.Label("encryption:recovery_key"),
			32,
		)
		if err != nil {
			return nil, err
		}
		defer crypto.Zero(encryptionKey)
	}

	key := recoveryKey
	if encryptionKey != nil {
		key = encryptionKey
	}

	ciphertext, nonce, err := crypto.Encrypt(key, masterKey, masterKeyAAD)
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

	signature, err := crypto.SignEd448(userSecretKeys.Ed448, messageToSign, version.Label("master_key"))
	if err != nil {
		return nil, err
	}

	return &EncryptedMasterKey{
		Version:    version.Bytes(),
		Ciphertext: ciphertext,
		Nonce:      nonce,
		Salt:       salt,
		Signature:  signature,
	}, nil
}

func DecryptMasterKey(encryptedMasterKey *EncryptedMasterKey, recoveryKey []byte, user *User) ([]byte, error) {
	if encryptedMasterKey == nil {
		return nil, errors.New("encryptedMasterKey cannot be nil")
	}
	if user == nil {
		return nil, errors.New("user cannot be nil")
	}
	if len(recoveryKey) == 0 {
		return nil, errors.New("recoveryKey cannot be empty")
	}
	if len(encryptedMasterKey.Ciphertext) == 0 {
		return nil, errors.New("ciphertext cannot be empty")
	}
	if len(encryptedMasterKey.Nonce) == 0 {
		return nil, errors.New("nonce cannot be empty")
	}
	if len(encryptedMasterKey.Salt) == 0 {
		return nil, errors.New("salt cannot be empty")
	}
	if len(encryptedMasterKey.Signature) == 0 {
		return nil, errors.New("signature cannot be empty")
	}
	if len(user.PublicKeys.MlKem768) == 0 || len(user.PublicKeys.X448) == 0 || len(user.PublicKeys.Ed448) == 0 {
		return nil, errors.New("user public keys are incomplete")
	}
	if len(recoveryKey) != 32 {
		return nil, errors.New("recoveryKey must be exactly 32 bytes")
	}
	if len(encryptedMasterKey.Salt) != 32 {
		return nil, errors.New("salt must be exactly 32 bytes")
	}
	if len(encryptedMasterKey.Nonce) != 12 {
		return nil, errors.New("nonce must be exactly 12 bytes")
	}
	if len(encryptedMasterKey.Signature) != ed448.SignatureSize {
		return nil, errors.New("signature must be exactly 114 bytes")
	}
	if len(encryptedMasterKey.Ciphertext) != 48 {
		return nil, errors.New("invalid master key ciphertext size")
	}
	if err := user.Validate(); err != nil {
		return nil, fmt.Errorf("user: %w", err)
	}

	var (
		err error
	)

	version, err := protocol.Parse(encryptedMasterKey.Version)
	if err != nil {
		return nil, err
	}
	if err := version.Check(); err != nil {
		return nil, err
	}

	signedMessage := crypto.ConcatBytes(
		version.Bytes(),
		encryptedMasterKey.Ciphertext,
		encryptedMasterKey.Nonce,
		encryptedMasterKey.Salt,
		user.PublicKeys.MlKem768,
		user.PublicKeys.X448,
		user.PublicKeys.Ed448,
	)

	var isSignatureValid bool
	isSignatureValid, err = crypto.VerifyEd448(user.PublicKeys.Ed448, signedMessage, encryptedMasterKey.Signature, version.Label("master_key"))
	if err != nil {
		return nil, err
	}

	if !isSignatureValid {
		return nil, errors.New("invalid Ed448 signature")
	}

	masterKeyAAD := crypto.BuildAAD("master_key",
		version,
		user.PublicKeys.MlKem768,
		user.PublicKeys.X448,
		user.PublicKeys.Ed448,
	)

	var encryptionKey []byte
	if version != protocol.V4_1 {
		encryptionKey, err = crypto.HKDF(
			recoveryKey,
			encryptedMasterKey.Salt,
			version.Label("encryption:recovery_key"),
			32,
		)
		if err != nil {
			return nil, err
		}
		defer crypto.Zero(encryptionKey)
	}

	key := recoveryKey
	if encryptionKey != nil {
		key = encryptionKey
	}

	masterKey, err := crypto.Decrypt(key, encryptedMasterKey.Ciphertext, encryptedMasterKey.Nonce, masterKeyAAD)
	if err != nil {
		return nil, err
	}

	return masterKey, nil
}
