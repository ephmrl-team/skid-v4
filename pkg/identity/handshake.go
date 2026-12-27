package identity

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/ephmrl-team/skid-v4/internal/crypto"
	"github.com/ephmrl-team/skid-v4/pkg/protocol"
)

type EncryptedSyncKey struct {
	Ciphertext []byte `json:"ciphertext"`
	Nonce      []byte `json:"nonce"`
}

type HandshakePayload struct {
	Version             []byte `json:"version"`
	ReceiverCiphertext  []byte `json:"receiver_ciphertext"`
	SenderEphemeralX448 []byte `json:"sender_ephemeral_x448"`
	SenderSignature     []byte `json:"sender_signature"`
	EncryptedSyncKey    EncryptedSyncKey
}

func buildHandshakeContextData(
	version protocol.Version,
	sender, receiver *User,
	ephemeralX448, receiverCiphertext []byte,
) []byte {
	fields := [][]byte{
		version.Bytes(),
		[]byte(sender.ID),
		[]byte(receiver.ID),
		sender.PublicKeys.X448,
		receiver.PublicKeys.X448,
		sender.PublicKeys.MlKem768,
		receiver.PublicKeys.MlKem768,
	}

	if version != protocol.V4_1 {
		fields = append(fields, sender.PublicKeys.Ed448, receiver.PublicKeys.Ed448)
	}

	fields = append(fields, ephemeralX448, receiverCiphertext)

	return crypto.ConcatBytes(fields...)
}

func InitiateKeyExchange(sender *User, senderSecretKeys *SecretKeys, receiver *User) (*HandshakePayload, []byte, []byte, []byte, error) {
	if err := sender.Validate(); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("initiate: sender: %w", err)
	}

	if err := receiver.Validate(); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("initiate: receiver: %w", err)
	}

	if senderSecretKeys == nil {
		return nil, nil, nil, nil, errors.New("initiate: senderSecretKeys cannot be nil")
	}

	if err := senderSecretKeys.Validate(sender); err != nil {
		return nil, nil, nil, nil, err
	}

	var (
		ephemeralX448Public          []byte
		ephemeralX448Secret          []byte
		receiverMlKemCiphertext      []byte
		receiverMlKemSharedSecret    []byte
		staticStaticECDHSharedSecret []byte
		ecdhSharedSecret             []byte
		syncMSK                      []byte
		temp                         []byte
		syncKey                      []byte
		syncAAD                      []byte
		syncKeyCiphertext            []byte
		syncKeyNonce                 []byte
		material                     []byte
		rootKey                      []byte
		chatKey                      []byte
		err                          error
	)

	defer func() {
		crypto.Zero(receiverMlKemSharedSecret)
		crypto.Zero(ecdhSharedSecret)
		crypto.Zero(staticStaticECDHSharedSecret)
		crypto.Zero(ephemeralX448Secret)

		crypto.Zero(syncMSK)
		crypto.Zero(temp)
		crypto.Zero(material)

		crypto.Zero(rootKey)

		if err != nil {
			crypto.Zero(syncKey)
			crypto.Zero(chatKey)
		}
	}()

	ephemeralX448Public, ephemeralX448Secret, err = crypto.GenerateECDHKeyPair()
	if err != nil {
		return nil, nil, nil, nil, err
	}

	receiverMlKemCiphertext, receiverMlKemSharedSecret, err = crypto.EncapsulateMLKEM(receiver.PublicKeys.MlKem768)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	ecdhSharedSecret, err = crypto.DeriveECDHSharedSecret(ephemeralX448Secret, receiver.PublicKeys.X448)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	staticStaticECDHSharedSecret, err = crypto.DeriveECDHSharedSecret(senderSecretKeys.X448, receiver.PublicKeys.X448)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	version := protocol.CurrentVersion()

	contextData := buildHandshakeContextData(
		version,
		sender,
		receiver,
		ephemeralX448Public,
		receiverMlKemCiphertext,
	)

	sessionID := sha256.Sum256(contextData)

	temp, err = crypto.HKDF(senderSecretKeys.X448, sessionID[:], version.Label("sync_step1"), 32)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	syncMSK, err = crypto.HKDF(senderSecretKeys.MlKem768, temp, version.Label("sync_master_key"), 32)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	syncKey, err = crypto.HKDF(syncMSK, sessionID[:], version.Label("sync_key"), 32)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	syncAAD = crypto.BuildAAD("sync_material",
		version,
		sessionID[:],
		[]byte(sender.ID),
		[]byte(receiver.ID),
		receiverMlKemCiphertext,
	)

	material = crypto.ConcatBytes(receiverMlKemSharedSecret, ecdhSharedSecret, staticStaticECDHSharedSecret)

	syncKeyCiphertext, syncKeyNonce, err = crypto.Encrypt(syncKey, material, syncAAD)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	rootKey, err = crypto.HKDF(material, sessionID[:], version.Label("root_key"), 32)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	chatKey, err = crypto.HKDF(rootKey, sessionID[:], version.Label("chat_key"), 32)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	signedData := crypto.ConcatBytes(
		contextData,
		syncKeyCiphertext,
		syncKeyNonce,
	)

	signature, err := crypto.SignEd448(
		senderSecretKeys.Ed448,
		signedData,
		version.Label("handshake_init"),
	)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	return &HandshakePayload{
		Version:             version.Bytes(),
		ReceiverCiphertext:  receiverMlKemCiphertext,
		SenderEphemeralX448: ephemeralX448Public,
		SenderSignature:     signature,
		EncryptedSyncKey: EncryptedSyncKey{
			Ciphertext: syncKeyCiphertext,
			Nonce:      syncKeyNonce,
		},
	}, chatKey, syncKey, sessionID[:], nil
}

func FinalizeKeyExchange(payload *HandshakePayload, sender *User, senderSecretKeys *SecretKeys, receiver *User, receiverSecretKeys *SecretKeys, isSelf bool) ([]byte, []byte, []byte, error) {
	if payload == nil {
		return nil, nil, nil, errors.New("finalize: payload cannot be nil")
	}

	if err := sender.Validate(); err != nil {
		return nil, nil, nil, fmt.Errorf("finalize: sender: %w", err)
	}

	if err := receiver.Validate(); err != nil {
		return nil, nil, nil, fmt.Errorf("finalize: receiver: %w", err)
	}

	if isSelf {
		if senderSecretKeys == nil {
			return nil, nil, nil, errors.New("finalize: senderSecretKeys cannot be nil when isSelf is true")
		}
		if err := senderSecretKeys.Validate(sender); err != nil {
			return nil, nil, nil, err
		}
	} else {
		if receiverSecretKeys == nil {
			return nil, nil, nil, errors.New("finalize: receiverSecretKeys cannot be nil when isSelf is false")
		}
		if err := receiverSecretKeys.Validate(receiver); err != nil {
			return nil, nil, nil, err
		}
	}

	var (
		receiverMlKemSharedSecret    []byte
		staticStaticECDHSharedSecret []byte
		ecdhSharedSecret             []byte
		syncMSK                      []byte
		temp                         []byte
		syncKey                      []byte
		material                     []byte
		rootKey                      []byte
		chatKey                      []byte
		err                          error
	)

	defer func() {
		crypto.Zero(receiverMlKemSharedSecret)
		crypto.Zero(ecdhSharedSecret)
		crypto.Zero(staticStaticECDHSharedSecret)

		crypto.Zero(temp)
		crypto.Zero(syncMSK)
		crypto.Zero(material)

		crypto.Zero(rootKey)

		if err != nil {
			crypto.Zero(syncKey)
			crypto.Zero(chatKey)
		}
	}()

	version, err := protocol.Parse(payload.Version)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := version.Check(); err != nil {
		return nil, nil, nil, err
	}

	contextData := buildHandshakeContextData(
		version,
		sender,
		receiver,
		payload.SenderEphemeralX448,
		payload.ReceiverCiphertext,
	)

	signedData := crypto.ConcatBytes(
		contextData,
		payload.EncryptedSyncKey.Ciphertext,
		payload.EncryptedSyncKey.Nonce,
	)

	valid, err := crypto.VerifyEd448(
		sender.PublicKeys.Ed448,
		signedData,
		payload.SenderSignature,
		version.Label("handshake_init"),
	)
	if err != nil {
		return nil, nil, nil, err
	}
	if !valid {
		return nil, nil, nil, errors.New("finalize: invalid sender signature")
	}

	sessionID := sha256.Sum256(contextData)

	if isSelf {
		temp, err = crypto.HKDF(senderSecretKeys.X448, sessionID[:], version.Label("sync_step1"), 32)
		if err != nil {
			return nil, nil, nil, err
		}

		syncMSK, err = crypto.HKDF(senderSecretKeys.MlKem768, temp, version.Label("sync_master_key"), 32)
		if err != nil {
			return nil, nil, nil, err
		}

		syncKey, err = crypto.HKDF(syncMSK, sessionID[:], version.Label("sync_key"), 32)
		if err != nil {
			return nil, nil, nil, err
		}

		syncAAD := crypto.BuildAAD("sync_material",
			version,
			sessionID[:],
			[]byte(sender.ID),
			[]byte(receiver.ID),
			payload.ReceiverCiphertext,
		)

		material, err = crypto.Decrypt(syncKey, payload.EncryptedSyncKey.Ciphertext, payload.EncryptedSyncKey.Nonce, syncAAD)
		if err != nil {
			return nil, nil, nil, err
		}
	} else {
		ecdhSharedSecret, err = crypto.DeriveECDHSharedSecret(receiverSecretKeys.X448, payload.SenderEphemeralX448)
		if err != nil {
			return nil, nil, nil, err
		}

		staticStaticECDHSharedSecret, err = crypto.DeriveECDHSharedSecret(receiverSecretKeys.X448, sender.PublicKeys.X448)
		if err != nil {
			return nil, nil, nil, err
		}

		receiverMlKemSharedSecret, err = crypto.DecapsulateMLKEM(receiverSecretKeys.MlKem768, payload.ReceiverCiphertext)
		if err != nil {
			return nil, nil, nil, err
		}

		material = crypto.ConcatBytes(receiverMlKemSharedSecret, ecdhSharedSecret, staticStaticECDHSharedSecret)

		temp, err = crypto.HKDF(receiverSecretKeys.X448, sessionID[:], version.Label("sync_step1"), 32)
		if err != nil {
			return nil, nil, nil, err
		}

		syncMSK, err = crypto.HKDF(receiverSecretKeys.MlKem768, temp, version.Label("sync_master_key"), 32)
		if err != nil {
			return nil, nil, nil, err
		}

		syncKey, err = crypto.HKDF(syncMSK, sessionID[:], version.Label("sync_key"), 32)
		if err != nil {
			return nil, nil, nil, err
		}
	}

	rootKey, err = crypto.HKDF(material, sessionID[:], version.Label("root_key"), 32)
	if err != nil {
		return nil, nil, nil, err
	}

	chatKey, err = crypto.HKDF(rootKey, sessionID[:], version.Label("chat_key"), 32)
	if err != nil {
		return nil, nil, nil, err
	}

	return chatKey, syncKey, sessionID[:], nil
}
