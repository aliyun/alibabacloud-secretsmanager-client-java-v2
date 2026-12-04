package com.aliyuncs.kms.secretsmanager.client.v2.utils;

import com.aliyuncs.kms.secretsmanager.client.v2.exception.CacheSecretException;
import org.junit.BeforeClass;
import org.junit.Test;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

public class AES256UtilsTest {

    private static final String SALT = "unit-test-salt";
    private static final byte[] KEY = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
    /**
     * 独立实现（Python hashlib.pbkdf2_hmac + hmac + cryptography AESGCM）生成的期望值：
     * PBKDF2-SHA256/200000 派生主密钥，再与记录 key 做 HMAC-SHA256，AES-256-GCM(128-bit tag)。
     */
    private static final byte[] KAT_IV = new byte[]{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
    private static final String KAT_PLAIN_TEXT = "known-answer-中文-😀";
    private static final String KAT_CIPHER_BASE64 = "eFjZUxfXYKZNgaNEXHMsJDhkeBJGADvz32i7r1cmo7UHM3Zf0fQ58Q==";

    @BeforeClass
    public static void registerLogger() {
        if (!CommonLogger.isRegistered(CacheClientConstant.MODE_NAME)) {
            CommonLogger.registerLogger(CacheClientConstant.MODE_NAME, LoggerFactory.getLogger(AES256UtilsTest.class));
        }
    }

    private static byte[] newIv() {
        byte[] iv = new byte[CacheClientConstant.IV_LENGTH];
        new SecureRandom().nextBytes(iv);
        return iv;
    }

    @Test
    public void testRoundTrip() throws Exception {
        String[] plainTexts = new String[]{
                "",
                "中文/emoji 😀",
                repeat("a", 1000) + "中文"
        };
        for (String plainText : plainTexts) {
            byte[] iv = newIv();
            byte[] cipher = AES256Utils.encrypt(AES256Utils.AES_256_GCM_MODE_KEY,
                    plainText.getBytes(StandardCharsets.UTF_8), KEY, iv, SALT);
            assertEquals(plainText, AES256Utils.decrypt(AES256Utils.AES_256_GCM_MODE_KEY,
                    cipher, KEY, iv, SALT));
        }
    }

    @Test
    public void testKnownAnswerVector() throws Exception {
        byte[] cipher = AES256Utils.encrypt(AES256Utils.AES_256_GCM_MODE_KEY,
                KAT_PLAIN_TEXT.getBytes(StandardCharsets.UTF_8), KEY, KAT_IV, SALT);
        assertEquals(KAT_CIPHER_BASE64, Base64.getEncoder().encodeToString(cipher));
        assertEquals(KAT_PLAIN_TEXT, AES256Utils.decrypt(AES256Utils.AES_256_GCM_MODE_KEY,
                Base64.getDecoder().decode(KAT_CIPHER_BASE64), KEY, KAT_IV, SALT));
    }

    @Test
    public void testDistinctRawKeysProduceDistinctCipher() throws Exception {
        byte[] keyA = new byte[32];
        Arrays.fill(keyA, (byte) 0x80);
        byte[] keyB = new byte[32];
        Arrays.fill(keyB, (byte) 0x81);
        byte[] iv = new byte[CacheClientConstant.IV_LENGTH];
        byte[] cipherA = AES256Utils.encrypt(AES256Utils.AES_256_GCM_MODE_KEY,
                "collision-check".getBytes(StandardCharsets.UTF_8), keyA, iv, SALT);
        byte[] cipherB = AES256Utils.encrypt(AES256Utils.AES_256_GCM_MODE_KEY,
                "collision-check".getBytes(StandardCharsets.UTF_8), keyB, iv, SALT);
        assertFalse("distinct raw keys must not collapse to the same AES key",
                Arrays.equals(cipherA, cipherB));
    }

    @Test(expected = CacheSecretException.class)
    public void testTamperedCipherIsRejected() throws Exception {
        byte[] iv = newIv();
        byte[] cipher = AES256Utils.encrypt(AES256Utils.AES_256_GCM_MODE_KEY,
                "tamper-check".getBytes(StandardCharsets.UTF_8), KEY, iv, SALT);
        byte[] tampered = Arrays.copyOf(cipher, cipher.length);
        tampered[tampered.length - 1] ^= 0x01;
        AES256Utils.decrypt(AES256Utils.AES_256_GCM_MODE_KEY, tampered, KEY, iv, SALT);
    }

    @Test(expected = CacheSecretException.class)
    public void testWrongKeyIsRejected() throws Exception {
        byte[] iv = newIv();
        byte[] cipher = AES256Utils.encrypt(AES256Utils.AES_256_GCM_MODE_KEY,
                "wrong-key".getBytes(StandardCharsets.UTF_8), KEY, iv, SALT);
        byte[] wrongKey = "fedcba9876543210fedcba9876543210".getBytes(StandardCharsets.UTF_8);
        AES256Utils.decrypt(AES256Utils.AES_256_GCM_MODE_KEY, cipher, wrongKey, iv, SALT);
    }

    @Test(expected = CacheSecretException.class)
    public void testLegacyModeIsRejected() throws Exception {
        AES256Utils.encrypt("001", "legacy".getBytes(StandardCharsets.UTF_8), KEY, newIv(), SALT);
    }

    private static String repeat(String value, int count) {
        StringBuilder builder = new StringBuilder(value.length() * count);
        for (int i = 0; i < count; i++) {
            builder.append(value);
        }
        return builder.toString();
    }
}