package com.aliyuncs.kms.secretsmanager.client.v2.cache;


import com.aliyun.tea.utils.StringUtils;
import com.aliyuncs.kms.secretsmanager.client.v2.exception.CacheSecretException;
import com.aliyuncs.kms.secretsmanager.client.v2.model.CacheSecretInfo;
import com.aliyuncs.kms.secretsmanager.client.v2.model.SecretInfo;
import com.aliyuncs.kms.secretsmanager.client.v2.utils.AES256Utils;
import com.aliyuncs.kms.secretsmanager.client.v2.utils.ArrayUtils;
import com.aliyuncs.kms.secretsmanager.client.v2.utils.CacheClientConstant;
import com.aliyuncs.kms.secretsmanager.client.v2.utils.CommonLogger;
import com.aliyuncs.kms.secretsmanager.client.v2.utils.JsonIOUtils;
import com.aliyuncs.kms.secretsmanager.client.v2.utils.JsonIOUtils.JsonReadException;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 本地文件存储Secret实现
 */
public class FileCacheSecretStoreStrategy implements CacheSecretStoreStrategy {

    private final static String JSON_FILE_NAME_PREFIX = "stage_";
    /**
     * 缓存文件格式版本后缀。新文件名带版本后缀（如 {@code stage_acs_current_v002.json}），
     * 旧文件 {@code stage_<stage>.json} 不读不删，保证降级可回迁。
     */
    private final static String JSON_FILE_NAME_VERSION_SUFFIX = "_v" + AES256Utils.AES_256_GCM_MODE_KEY;
    private final static String JSON_FILE_NAME_SUFFIX = ".json";

    /**
     * 缓存凭据文件路径
     */
    private String cacheSecretPath;

    /**
     * 首次启动时候是否允许从文件进行加载，true为允许
     */
    private boolean reloadOnStart;

    /**
     * 加解密过程中使用的salt
     */
    private String salt;

    private final Set<String> reloadedSet = new HashSet<>();
    private final Map<String, CacheSecretInfo> cacheSecretInfoMap = new ConcurrentHashMap<>();


    public FileCacheSecretStoreStrategy() {
        // do nothing
    }

    public FileCacheSecretStoreStrategy(String cacheSecretPath, boolean reloadOnStart, String salt) {
        this.cacheSecretPath = cacheSecretPath;
        this.reloadOnStart = reloadOnStart;
        this.salt = salt;
    }

    @Override
    public void init() throws CacheSecretException {
        if (StringUtils.isEmpty(cacheSecretPath)) {
            cacheSecretPath = ".";
        }
        if (StringUtils.isEmpty(salt)) {
            throw new IllegalArgumentException("the argument[salt] must not be null");
        }
    }

    @Override
    public void storeSecret(CacheSecretInfo cacheSecretInfo) throws CacheSecretException {
	    CacheSecretInfo memoryCacheSecretInfo = cacheSecretInfo.clone();
        CacheSecretInfo fileCacheSecretInfo = cacheSecretInfo.clone();
        SecretInfo secretInfo = fileCacheSecretInfo.getSecretInfo();
        String secretValue = secretInfo.getSecretValue();
        secretInfo.setSecretValue(encryptSecretVale(secretValue, generateRandomKey()));
        String fileName = cacheFileName(cacheSecretInfo.getStage());
        String cacheSecretPath = this.cacheSecretPath + File.separatorChar + secretInfo.getSecretName();
        if (JsonIOUtils.exists(cacheSecretPath, fileName)) {
            JsonIOUtils.delete(cacheSecretPath, fileName);
        }
        JsonIOUtils.writeObject(cacheSecretPath, fileName, fileCacheSecretInfo);
        cacheSecretInfoMap.put(secretInfo.getSecretName(), memoryCacheSecretInfo);
        reloadedSet.add(cacheSecretInfo.getSecretInfo().getSecretName());
    }

    @Override
    public CacheSecretInfo getCacheSecretInfo(String secretName) throws CacheSecretException {
        if (!reloadOnStart && !reloadedSet.contains(secretName)) {
            return null;
        }
        CacheSecretInfo memoryCacheSecretInfo = cacheSecretInfoMap.get(secretName);
        if (memoryCacheSecretInfo != null) {
            return memoryCacheSecretInfo;
        }
        String fileName = cacheFileName(CacheClientConstant.STAGE_ACS_CURRENT);
        String cacheSecretPath = this.cacheSecretPath + File.separatorChar + secretName;
        CacheSecretInfo cacheSecretInfo = null;
        try {
            cacheSecretInfo = JsonIOUtils.readObject(cacheSecretPath, fileName, CacheSecretInfo.class);
            if (cacheSecretInfo != null) {
                SecretInfo secretInfo = cacheSecretInfo.getSecretInfo();
                if (secretInfo == null || secretInfo.getSecretName() == null) {
                    throw new IllegalArgumentException("cache missing secretInfo or secretName");
                }
                secretInfo.setSecretValue(decryptSecretVale(secretInfo.getSecretValue()));
            }
        } catch (CacheSecretException | IllegalArgumentException e) {
            discardInvalidCache(secretName, cacheSecretPath, fileName, e);
            return null;
        } catch (JsonReadException e) {
            if (e.isIoFailure()) {
                warnCache(secretName, "cache read failed, keep file and refetch", e);
                return null;
            }
            discardInvalidCache(secretName, cacheSecretPath, fileName, e);
            return null;
        } catch (RuntimeException e) {
            discardInvalidCache(secretName, cacheSecretPath, fileName, e);
            return null;
        }
        if (cacheSecretInfo == null) {
            return null;
        }
        cacheSecretInfoMap.put(cacheSecretInfo.getSecretInfo().getSecretName(), cacheSecretInfo);
        return cacheSecretInfo;
    }

    private static String cacheFileName(String stage) {
        return (JSON_FILE_NAME_PREFIX + stage + JSON_FILE_NAME_VERSION_SUFFIX + JSON_FILE_NAME_SUFFIX).toLowerCase();
    }

    private String encryptSecretVale(String secretValue, byte[] key) throws CacheSecretException {
        byte[] iv = new byte[CacheClientConstant.IV_LENGTH];
        SecureRandom secureRandom = new SecureRandom();
        secureRandom.nextBytes(iv);
        byte[] modeKeyBytes = AES256Utils.AES_256_GCM_MODE_KEY.getBytes(StandardCharsets.UTF_8);
        byte[] bytes = ArrayUtils.concatAll(modeKeyBytes, key, iv,
                AES256Utils.encrypt(AES256Utils.AES_256_GCM_MODE_KEY, secretValue.getBytes(StandardCharsets.UTF_8), key, iv, salt));
        return Base64.getEncoder().encodeToString(bytes);
    }

    private String decryptSecretVale(String secretValue) throws CacheSecretException {
        byte[] decodeBytes = Base64.getDecoder().decode(secretValue);
        byte[] modeKeyBytes = AES256Utils.AES_256_GCM_MODE_KEY.getBytes(StandardCharsets.UTF_8);
        int offset = 0;
        String mode = new String(Arrays.copyOfRange(decodeBytes, offset, offset + modeKeyBytes.length), StandardCharsets.UTF_8);
        offset += modeKeyBytes.length;
        if (!AES256Utils.AES_256_GCM_MODE_KEY.equals(mode)) {
            throw new CacheSecretException("unsupported cache format");
        }
        byte[] keyBytes = Arrays.copyOfRange(decodeBytes, offset, offset + CacheClientConstant.RANDOM_KEY_LENGTH);
        offset += CacheClientConstant.RANDOM_KEY_LENGTH;
        byte[] ivBytes = Arrays.copyOfRange(decodeBytes, offset, offset + CacheClientConstant.IV_LENGTH);
        offset += CacheClientConstant.IV_LENGTH;
        byte[] secretBytes = Arrays.copyOfRange(decodeBytes, offset, decodeBytes.length);
        return AES256Utils.decrypt(mode, secretBytes, keyBytes, ivBytes, salt);
    }

    private void discardInvalidCache(String secretName, String cacheSecretPath, String fileName, Exception e) {
        warnCache(secretName, "discard invalid cache", e);
        JsonIOUtils.delete(cacheSecretPath, fileName);
    }

    private static void warnCache(String secretName, String action, Exception e) {
        if (CommonLogger.isRegistered(CacheClientConstant.MODE_NAME)) {
            CommonLogger.getCommonLogger(CacheClientConstant.MODE_NAME)
                    .warnf("action:getCacheSecretInfo, {} for secret[{}]: {}", action, secretName, e.getMessage());
        }
    }

    private byte[] generateRandomKey() {
        SecureRandom random = new SecureRandom();
        byte[] bytes = new byte[CacheClientConstant.RANDOM_KEY_LENGTH];
        random.nextBytes(bytes);
        return bytes;
    }

    @Override
    public void close() throws IOException {
        // do nothing
    }
}
