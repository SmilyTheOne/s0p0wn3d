/*
 * crypto.c — s0P0wn3d Cryptographic Operations (M2)
 *
 * Implementation using OpenSSL.
 *   - RSA-2048 with OAEP (SHA-256) for key exchange
 *   - AES-256-CBC with PKCS#7 padding for data encryption
 *   - Base64 encoding/decoding for HTTP transport
 *
 * ATT&CK: T1573 (Encrypted Channel)
 */

#include "crypto.h"

#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/err.h>
#include <string.h>
#include <stdio.h>

/* ── RSA Key Generation ────────────────────────────────────────────── */

int crypto_rsa_keygen(char *pub_pem, size_t pub_pem_size,
                      char *priv_pem, size_t priv_pem_size)
{
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", 2048);
    if (!pkey) return -1;

    /* Write public key to PEM */
    BIO *bio_pub = BIO_new(BIO_s_mem());
    if (!bio_pub || !PEM_write_bio_PUBKEY(bio_pub, pkey)) {
        BIO_free(bio_pub);
        EVP_PKEY_free(pkey);
        return -1;
    }
    char *pub_data = NULL;
    long pub_len = BIO_get_mem_data(bio_pub, &pub_data);
    if (pub_len <= 0 || (size_t)pub_len >= pub_pem_size) {
        BIO_free(bio_pub);
        EVP_PKEY_free(pkey);
        return -1;
    }
    memcpy(pub_pem, pub_data, pub_len);
    pub_pem[pub_len] = '\0';
    BIO_free(bio_pub);

    /* Write private key to PEM */
    BIO *bio_priv = BIO_new(BIO_s_mem());
    if (!bio_priv || !PEM_write_bio_PrivateKey(bio_priv, pkey, NULL, NULL, 0, NULL, NULL)) {
        BIO_free(bio_priv);
        EVP_PKEY_free(pkey);
        return -1;
    }
    char *priv_data = NULL;
    long priv_len = BIO_get_mem_data(bio_priv, &priv_data);
    if (priv_len <= 0 || (size_t)priv_len >= priv_pem_size) {
        BIO_free(bio_priv);
        EVP_PKEY_free(pkey);
        return -1;
    }
    memcpy(priv_pem, priv_data, priv_len);
    priv_pem[priv_len] = '\0';
    BIO_free(bio_priv);

    EVP_PKEY_free(pkey);
    return 0;
}

/* ── RSA Load ──────────────────────────────────────────────────────── */

int crypto_rsa_load(const char *pub_pem, const char *priv_pem,
                    void **rsa_ctx)
{
    (void)pub_pem;
    (void)priv_pem;
    (void)rsa_ctx;
    /* For M2, we use PEM strings directly in encrypt/decrypt.
     * This function is provided for future use with cached contexts. */
    return 0;
}

void crypto_rsa_free(void *rsa_ctx)
{
    (void)rsa_ctx;
}

/* ── RSA Encrypt (OAEP) ────────────────────────────────────────────── */

int crypto_rsa_encrypt(const char *pub_pem,
                       const unsigned char *plaintext, size_t plaintext_len,
                       unsigned char *out, size_t *out_len)
{
    /* Parse public key from PEM */
    BIO *bio = BIO_new_mem_buf(pub_pem, -1);
    if (!bio) return -1;

    EVP_PKEY *pkey = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!pkey) return -1;

    /* RSA OAEP encrypt */
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if (!ctx) { EVP_PKEY_free(pkey); return -1; }

    if (EVP_PKEY_encrypt_init(ctx) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return -1;
    }

    /* Set OAEP with SHA-256 */
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return -1;
    }
    if (EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return -1;
    }
    if (EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256()) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return -1;
    }

    /* Determine output size */
    size_t enc_len = 0;
    if (EVP_PKEY_encrypt(ctx, NULL, &enc_len, plaintext, plaintext_len) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return -1;
    }

    /* Encrypt */
    if (EVP_PKEY_encrypt(ctx, out, &enc_len, plaintext, plaintext_len) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return -1;
    }

    *out_len = enc_len;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return 0;
}

/* ── RSA Decrypt (OAEP) ────────────────────────────────────────────── */

int crypto_rsa_decrypt(const char *priv_pem,
                       const unsigned char *ciphertext, size_t ciphertext_len,
                       unsigned char *out, size_t *out_len)
{
    /* Parse private key from PEM */
    BIO *bio = BIO_new_mem_buf(priv_pem, -1);
    if (!bio) return -1;

    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!pkey) return -1;

    /* RSA OAEP decrypt */
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if (!ctx) { EVP_PKEY_free(pkey); return -1; }

    if (EVP_PKEY_decrypt_init(ctx) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return -1;
    }

    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return -1;
    }
    if (EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return -1;
    }
    if (EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256()) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return -1;
    }

    /* Determine output size */
    size_t dec_len = 0;
    if (EVP_PKEY_decrypt(ctx, NULL, &dec_len, ciphertext, ciphertext_len) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return -1;
    }

    /* Decrypt */
    if (EVP_PKEY_decrypt(ctx, out, &dec_len, ciphertext, ciphertext_len) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return -1;
    }

    *out_len = dec_len;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return 0;
}

/* ── AES-256-CBC Encrypt ───────────────────────────────────────────── */

int crypto_aes_encrypt(const unsigned char *key,
                       const unsigned char *plaintext, size_t plaintext_len,
                       unsigned char *out, size_t *out_len)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    /* Generate random IV */
    unsigned char iv[AES_IV_SIZE];
    if (RAND_bytes(iv, AES_IV_SIZE) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    /* Output: [IV][ciphertext] */
    memcpy(out, iv, AES_IV_SIZE);

    int len = 0;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    if (EVP_EncryptUpdate(ctx, out + AES_IV_SIZE, &len,
                          plaintext, (int)plaintext_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    int final_len = 0;
    if (EVP_EncryptFinal_ex(ctx, out + AES_IV_SIZE + len, &final_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    *out_len = AES_IV_SIZE + (size_t)len + (size_t)final_len;
    EVP_CIPHER_CTX_free(ctx);
    return 0;
}

/* ── AES-256-CBC Decrypt ───────────────────────────────────────────── */

int crypto_aes_decrypt(const unsigned char *key,
                       const unsigned char *ciphertext, size_t ciphertext_len,
                       unsigned char *out, size_t *out_len)
{
    if (ciphertext_len < AES_IV_SIZE + 16) return -1;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    /* Extract IV from first 16 bytes */
    const unsigned char *iv = ciphertext;
    const unsigned char *data = ciphertext + AES_IV_SIZE;
    size_t data_len = ciphertext_len - AES_IV_SIZE;

    int len = 0;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    if (EVP_DecryptUpdate(ctx, out, &len, data, (int)data_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    int final_len = 0;
    if (EVP_DecryptFinal_ex(ctx, out + len, &final_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    *out_len = (size_t)len + (size_t)final_len;
    EVP_CIPHER_CTX_free(ctx);
    return 0;
}

/* ── Random Bytes ──────────────────────────────────────────────────── */

int crypto_random(unsigned char *out, size_t len)
{
    return RAND_bytes(out, (int)len) == 1 ? 0 : -1;
}

/* ── Base64 Encode ─────────────────────────────────────────────────── */

int crypto_base64_encode(const unsigned char *in, size_t in_len,
                         char *out, size_t out_size)
{
    /* OpenSSL BIO-based base64 */
    BIO *b64 = BIO_new(BIO_f_base64());
    BIO *mem = BIO_new(BIO_s_mem());
    BIO *bio = BIO_push(b64, mem);

    BIO_set_flags(bio, BIO_FLAGS_BASE64_NO_NL); /* No newlines */
    BIO_write(bio, in, (int)in_len);
    BIO_flush(bio);

    char *b64_buf = NULL;
    int b64_len = BIO_get_mem_data(mem, &b64_buf);
    if (b64_len < 0 || (size_t)b64_len >= out_size) {
        BIO_free_all(bio);
        return -1;
    }

    memcpy(out, b64_buf, b64_len);
    out[b64_len] = '\0';
    BIO_free_all(bio);
    return 0;
}

/* ── Base64 Decode ─────────────────────────────────────────────────── */

int crypto_base64_decode(const char *in, size_t in_len,
                         unsigned char *out, size_t *out_len)
{
    BIO *b64 = BIO_new(BIO_f_base64());
    BIO *mem = BIO_new_mem_buf(in, (int)in_len);
    BIO *bio = BIO_push(b64, mem);

    BIO_set_flags(bio, BIO_FLAGS_BASE64_NO_NL);

    int decoded_len = BIO_read(bio, out, (int)in_len);
    if (decoded_len < 0) {
        BIO_free_all(bio);
        return -1;
    }

    *out_len = (size_t)decoded_len;
    BIO_free_all(bio);
    return 0;
}