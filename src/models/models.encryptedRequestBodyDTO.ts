/**
 * The output of {@linkcode Encryptor.encryptContent} and the expected input of
 * {@linkcode Encryptor.decryptContent}.
 *
 * Contains the AES-256-GCM initialization vector and the encrypted ciphertext.
 * Both fields must be transmitted together for decryption to succeed.
 */
export interface EncryptedBodyDTO {
    /**
     * The Base64-encoded AES initialization vector (12 random bytes).
     *
     * Must be passed unchanged to {@linkcode Encryptor.decryptContent}.
     */
    iv: string;

    /**
     * The encrypted ciphertext, ending with the 16-byte tag that reveals any change.
     *
     * - For `"app"` platform: Base64-encoded.
     * - For `"browser"` platform: hex-encoded.
     */
    hash: string;
}