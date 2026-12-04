package com.aliyuncs.kms.secretsmanager.client.v2.utils;

import com.aliyuncs.kms.secretsmanager.client.v2.exception.CacheSecretException;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class AES256Utils {
    public final static String AES_256_GCM_MODE_KEY = "002";
    /**
     * @deprecated 旧文件缓存格式（AES/CBC）已不再支持；保留该常量仅用于源码兼容。
     */
    @Deprecated
    public final static String AES_256_CBC_MODE_KEY = "001";
    public final static String PBKDF2WithHmacSHA256 = "PBKDF2WithHmacSHA256";
    private static final String AES_ALGORITHM = "AES";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final int GCM_TAG_BITS = 128;
    private static final int PBKDF2_ITERATIONS = 200_000;
    private static final int KEY_BITS = 256;
    /**
     * PBKDF2 的领域分隔口令。200,000 次迭代按 salt 只执行一次并缓存主密钥，
     * 每条记录再用自身的随机 key 经 HMAC-SHA256 混合出最终 AES key，
     * 避免每个凭据都承担一次 PBKDF2 的线性开销。
     */
    private static final char[] MASTER_KEY_DOMAIN =
            "alibabacloud-secretsmanager-file-cache-v002".toCharArray();
    private static final Map<String, byte[]> MASTER_KEY_CACHE = new ConcurrentHashMap<>();

    private AES256Utils() {
        // do nothing
    }

    public static byte[] encrypt(String mode, byte[] data, byte[] secret, byte[] iv, String salt) throws CacheSecretException {
        checkMode(mode);
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, getSecretKeySpec(secret, salt), new GCMParameterSpec(GCM_TAG_BITS, iv));
            return cipher.doFinal(data);
        } catch (Exception e) {
            CommonLogger.getCommonLogger(CacheClientConstant.MODE_NAME).errorf("action:AES256Encrypt", e);
            throw new CacheSecretException("AES256 encrypt fail", e);
        }
    }

    public static String decrypt(String mode, byte[] data, byte[] secret, byte[] iv, String salt) throws CacheSecretException {
        checkMode(mode);
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, getSecretKeySpec(secret, salt), new GCMParameterSpec(GCM_TAG_BITS, iv));
            return new String(cipher.doFinal(data), StandardCharsets.UTF_8);
        } catch (Exception e) {
            CommonLogger.getCommonLogger(CacheClientConstant.MODE_NAME).errorf("action:AES256Decrypt", e);
            throw new CacheSecretException("AES256 decrypt fail", e);
        }
    }

    private static void checkMode(String mode) throws CacheSecretException {
        if (!AES_256_GCM_MODE_KEY.equals(mode)) {
            throw new CacheSecretException("unsupported cache format");
        }
    }

    private static SecretKeySpec getSecretKeySpec(byte[] secret, String salt) {
        byte[] masterKey = MASTER_KEY_CACHE.computeIfAbsent(salt, AES256Utils::deriveMasterKey);
        return new SecretKeySpec(hmacSha256(masterKey, secret), AES_ALGORITHM);
    }

    private static byte[] deriveMasterKey(String salt) {
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(PBKDF2WithHmacSHA256);
            KeySpec spec = new PBEKeySpec(MASTER_KEY_DOMAIN,
                    salt.getBytes(StandardCharsets.UTF_8), PBKDF2_ITERATIONS, KEY_BITS);
            return factory.generateSecret(spec).getEncoded();
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new IllegalStateException("master key derive fail", e);
        }
    }

    private static byte[] hmacSha256(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(key, HMAC_ALGORITHM));
            return mac.doFinal(data);
        } catch (Exception e) {
            throw new IllegalStateException("hmac fail", e);
        }
    }
}
