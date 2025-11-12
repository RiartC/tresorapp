package ch.bbw.pr.tresorbackend.util;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.util.Base64;

/**
 * EncryptUtil - AES-GCM Verschlüsselung mit PBKDF2 Key-Derivation
 *
 * Sicherheitsfeatures:
 * - AES-256 GCM Mode (Authenticated Encryption)
 * - PBKDF2 für Key-Derivation aus Passwort
 * - Salt für eindeutige Keys pro User
 * - IV (Initialization Vector) für eindeutige Verschlüsselung
 */
public class EncryptUtil {



    private SecretKey secretKey;
    private static final String ALGORITHM = "AES/GCM/NoPadding";
    private static final int KEY_LENGTH = 256;
    private static final int IV_LENGTH = 12; // 12 bytes für GCM
    private static final int TAG_LENGTH = 128; // 128 bit authentication tag
    private static final int ITERATION_COUNT = 65536; // PBKDF2 Iterationen

    /**
     * Konstruktor: Leitet AES-Key aus Passwort und Salt ab
     *
     * @param password User-Passwort
     * @param salt Eindeutiger Salt pro User
     */
    public EncryptUtil(String password, String salt) {


        try {
            // PBKDF2 für Key-Derivation (Password-Based Key Derivation Function)
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            KeySpec spec = new PBEKeySpec(
                password.toCharArray(),
                salt.getBytes(StandardCharsets.UTF_8),
                ITERATION_COUNT,
                KEY_LENGTH
            );
            SecretKey tmp = factory.generateSecret(spec);
            this.secretKey = new SecretKeySpec(tmp.getEncoded(), "AES");

            System.out.println("EncryptUtil: AES Key successfully derived from password and salt");
        } catch (Exception e) {
            throw new RuntimeException("Error creating encryption key: " + e.getMessage(), e);
        }
    }

    /**
     * Verschlüsselt einen Text mit AES-GCM
     * Der IV wird zufällig generiert und dem Ciphertext vorangestellt
     *
     * @param plainText Klartext
     * @return Base64-kodierter String: [IV][Ciphertext]
     */
    public String encrypt(String plainText) {


        try {
            // Zufälligen IV generieren (wichtig für Sicherheit!)
            byte[] iv = new byte[IV_LENGTH];
            SecureRandom random = new SecureRandom();
            random.nextBytes(iv);

            // Cipher initialisieren
            Cipher cipher = Cipher.getInstance(ALGORITHM);
            GCMParameterSpec parameterSpec = new GCMParameterSpec(TAG_LENGTH, iv);
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, parameterSpec);



            // Verschlüsseln
            byte[] cipherText = cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));

            // IV + Ciphertext kombinieren
            ByteBuffer byteBuffer = ByteBuffer.allocate(IV_LENGTH + cipherText.length);
            byteBuffer.put(iv);
            byteBuffer.put(cipherText);

            // Base64 kodieren für Speicherung in DB
            return Base64.getEncoder().encodeToString(byteBuffer.array());

        } catch (Exception e) {
            throw new RuntimeException("Error encrypting data: " + e.getMessage(), e);
        }
    }

    /**
     * Entschlüsselt einen mit encrypt() verschlüsselten Text
     * Extrahiert IV aus dem Ciphertext
     *
     * @param cipherText Base64-kodierter String: [IV][Ciphertext]
     * @return Entschlüsselter Klartext
     */
    public String decrypt(String cipherText) {


        try {
            // Base64 dekodieren
            byte[] decoded = Base64.getDecoder().decode(cipherText);

            // IV und Ciphertext trennen
            ByteBuffer byteBuffer = ByteBuffer.wrap(decoded);
            byte[] iv = new byte[IV_LENGTH];
            byteBuffer.get(iv);
            byte[] encrypted = new byte[byteBuffer.remaining()];
            byteBuffer.get(encrypted);

            // Cipher initialisieren
            Cipher cipher = Cipher.getInstance(ALGORITHM);
            GCMParameterSpec parameterSpec = new GCMParameterSpec(TAG_LENGTH, iv);
            cipher.init(Cipher.DECRYPT_MODE, secretKey, parameterSpec);



            // Entschlüsseln
            byte[] plainText = cipher.doFinal(encrypted);

            return new String(plainText, StandardCharsets.UTF_8);

        } catch (Exception e) {
            throw new RuntimeException("Error decrypting data: " + e.getMessage(), e);
        }
    }
}
