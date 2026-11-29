/*
 * crypto.h — s0P0wn3d Cryptographic Operations (M2)
 *
 * Hybrid encryption:
 *   - RSA-2048 OAEP for key exchange (one-time)
 *   - AES-256-CBC for all subsequent data
 *
 * All public functions return 0 on success, -1 on failure.
 *
 * ATT&CK: T1573 (Encrypted Channel)
 */

#ifndef S0P0WN3D_CRYPTO_H
#define S0P0WN3D_CRYPTO_H

#include <stddef.h>

/* ── Constants ─────────────────────────────────────────────────────── */

#define RSA_KEY_BITS      2048
#define AES_KEY_SIZE      32      /* 256 bits */
#define AES_IV_SIZE       16      /* 128 bits (AES block size) */
#define RSA_OAEP_SHA      1       /* SHA-256 for OAEP */

/* Max sizes for encrypted/decrypted buffers */
#define MAX_ENCRYPTED_LEN 16512   /* 16384 + RSA overhead */
#define MAX_DECRYPTED_LEN 16384

/* ── RSA Key Management ────────────────────────────────────────────── */

/*
 * Generate a 2048-bit RSA key pair.
 * pub_pem: buffer to receive PEM-encoded public key (caller allocates >= 2048 bytes)
 * priv_pem: buffer to receive PEM-encoded private key (caller allocates >= 2048 bytes)
 */
int crypto_rsa_keygen(char *pub_pem, size_t pub_pem_size,
                      char *priv_pem, size_t priv_pem_size);

/*
 * Load RSA keys from PEM strings.
 * Returns 0 on success.
 */
int crypto_rsa_load(const char *pub_pem, const char *priv_pem,
                    void **rsa_ctx);

/*
 * Free RSA context.
 */
void crypto_rsa_free(void *rsa_ctx);

/*
 * Encrypt a short message (<= 245 bytes for RSA-2048 OAEP-SHA256)
 * using the public key.
 * out: buffer for ciphertext (caller allocates >= 256 bytes)
 * out_len: receives the ciphertext length
 */
int crypto_rsa_encrypt(const char *pub_pem,
                       const unsigned char *plaintext, size_t plaintext_len,
                       unsigned char *out, size_t *out_len);

/*
 * Decrypt a message using the private key.
 * out: buffer for plaintext (caller allocates >= 256 bytes)
 * out_len: receives the plaintext length
 */
int crypto_rsa_decrypt(const char *priv_pem,
                       const unsigned char *ciphertext, size_t ciphertext_len,
                       unsigned char *out, size_t *out_len);

/* ── AES-256-CBC ───────────────────────────────────────────────────── */

/*
 * Encrypt data with AES-256-CBC.
 * key: 32-byte session key
 * plaintext: data to encrypt
 * plaintext_len: length of plaintext
 * out: buffer for output (must be >= plaintext_len + AES_IV_SIZE + 16)
 *       Output format: [16-byte IV][ciphertext][PKCS7 padding]
 * out_len: receives total output length
 */
int crypto_aes_encrypt(const unsigned char *key,
                       const unsigned char *plaintext, size_t plaintext_len,
                       unsigned char *out, size_t *out_len);

/*
 * Decrypt data with AES-256-CBC.
 * key: 32-byte session key
 * ciphertext: data to decrypt (format: [16-byte IV][ciphertext])
 * ciphertext_len: length of ciphertext buffer
 * out: buffer for plaintext (caller allocates >= ciphertext_len)
 * out_len: receives plaintext length
 */
int crypto_aes_decrypt(const unsigned char *key,
                       const unsigned char *ciphertext, size_t ciphertext_len,
                       unsigned char *out, size_t *out_len);

/* ── Random Generation ─────────────────────────────────────────────── */

/*
 * Generate cryptographically secure random bytes.
 * out: buffer to fill
 * len: number of bytes to generate
 */
int crypto_random(unsigned char *out, size_t len);

/* ── Base64 (for HTTP transport) ───────────────────────────────────── */

/*
 * Encode raw bytes to base64.
 * out: buffer for base64 string (must be >= (in_len * 4 / 3) + 1)
 * Returns 0 on success.
 */
int crypto_base64_encode(const unsigned char *in, size_t in_len,
                         char *out, size_t out_size);

/*
 * Decode a base64 string to raw bytes.
 * out: buffer for decoded bytes (must be >= in_len * 3 / 4 + 1)
 * out_len: receives decoded length
 */
int crypto_base64_decode(const char *in, size_t in_len,
                         unsigned char *out, size_t *out_len);

#endif /* S0P0WN3D_CRYPTO_H */