package com.aliyuncs.kms.secretsmanager.client.v2;

import com.aliyuncs.kms.secretsmanager.client.v2.cache.DefaultSecretCacheHook;
import com.aliyuncs.kms.secretsmanager.client.v2.cache.FileCacheSecretStoreStrategy;
import com.aliyuncs.kms.secretsmanager.client.v2.model.CacheSecretInfo;
import com.aliyuncs.kms.secretsmanager.client.v2.model.SecretInfo;
import com.aliyuncs.kms.secretsmanager.client.v2.utils.CacheClientConstant;
import com.aliyuncs.kms.secretsmanager.client.v2.utils.CommonLogger;
import com.aliyuncs.kms.secretsmanager.client.v2.utils.JsonIOUtils;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.ObjectStreamClass;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Base64;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class TestFileCacheSecretStoreStrategy {

    private static final String SECRET_NAME = "cache_secret_name";
    private static final String SALT = "unit-test-salt";
    private static final String SECRET_VALUE = "{\"accessKey\":\"fake-ak\",\"accessSecret\":\"fake-sk\",\"中文\":\"值😀\"}";
    private static final String LEGACY_FILE_NAME =
            ("stage_" + CacheClientConstant.STAGE_ACS_CURRENT + ".json").toLowerCase();
    private static final String NEW_FILE_NAME =
            ("stage_" + CacheClientConstant.STAGE_ACS_CURRENT + "_v002.json").toLowerCase();

    @Rule
    public TemporaryFolder tempFolder = new TemporaryFolder();

    @BeforeClass
    public static void registerLogger() {
        if (!CommonLogger.isRegistered(CacheClientConstant.MODE_NAME)) {
            CommonLogger.registerLogger(CacheClientConstant.MODE_NAME,
                    LoggerFactory.getLogger(TestFileCacheSecretStoreStrategy.class));
        }
    }

    private FileCacheSecretStoreStrategy newStrategy(String path) {
        return new FileCacheSecretStoreStrategy(path, true, SALT);
    }

    private CacheSecretInfo newCacheSecretInfo() {
        SecretInfo secretInfo = new SecretInfo(SECRET_NAME, "version-id", SECRET_VALUE,
                CacheClientConstant.TEXT_DATA_TYPE, String.valueOf(System.currentTimeMillis()));
        return new DefaultSecretCacheHook(CacheClientConstant.STAGE_ACS_CURRENT).put(secretInfo);
    }

    private CacheSecretInfo legacyCacheSecretInfo() {
        // 旧格式 fixture："001" + key(32B) + iv(16B) + 任意密文
        byte[] mode = "001".getBytes(StandardCharsets.UTF_8);
        byte[] key = new byte[CacheClientConstant.RANDOM_KEY_LENGTH];
        byte[] legacyIv = new byte[16];
        byte[] cipher = new byte[]{1, 2, 3};
        byte[] legacyValue = new byte[mode.length + key.length + legacyIv.length + cipher.length];
        System.arraycopy(mode, 0, legacyValue, 0, mode.length);
        System.arraycopy(key, 0, legacyValue, mode.length, key.length);
        System.arraycopy(legacyIv, 0, legacyValue, mode.length + key.length, legacyIv.length);
        System.arraycopy(cipher, 0, legacyValue, mode.length + key.length + legacyIv.length, cipher.length);

        CacheSecretInfo legacy = newCacheSecretInfo();
        legacy.getSecretInfo().setSecretValue(Base64.getEncoder().encodeToString(legacyValue));
        return legacy;
    }

    private CacheSecretInfo tamperedCacheSecretInfo() {
        // 新格式前缀 + 合法长度 key/iv，但密文段随机 —— GCM 认证必然失败
        byte[] mode = "002".getBytes(StandardCharsets.UTF_8);
        byte[] key = new byte[CacheClientConstant.RANDOM_KEY_LENGTH];
        byte[] iv = new byte[CacheClientConstant.IV_LENGTH];
        byte[] cipher = new byte[16];
        byte[] value = new byte[mode.length + key.length + iv.length + cipher.length];
        System.arraycopy(mode, 0, value, 0, mode.length);
        System.arraycopy(key, 0, value, mode.length, key.length);
        System.arraycopy(iv, 0, value, mode.length + key.length, iv.length);

        CacheSecretInfo tampered = newCacheSecretInfo();
        tampered.getSecretInfo().setSecretValue(Base64.getEncoder().encodeToString(value));
        return tampered;
    }

    @Test
    public void testStoreAndGetFromFile() throws Exception {
        String path = tempFolder.getRoot().getAbsolutePath();
        String secretDir = path + File.separatorChar + SECRET_NAME;

        FileCacheSecretStoreStrategy writer = newStrategy(path);
        writer.init();
        writer.storeSecret(newCacheSecretInfo());

        assertTrue("new format cache file should be written",
                JsonIOUtils.exists(secretDir, NEW_FILE_NAME));
        assertFalse("legacy cache file name should not be written",
                JsonIOUtils.exists(secretDir, LEGACY_FILE_NAME));

        FileCacheSecretStoreStrategy reader = newStrategy(path);
        reader.init();
        CacheSecretInfo cached = reader.getCacheSecretInfo(SECRET_NAME);
        assertNotNull(cached);
        assertEquals(SECRET_VALUE, cached.getSecretInfo().getSecretValue());
    }

    @Test
    public void testLegacyCacheFileIsIgnoredAndUntouched() throws Exception {
        String path = tempFolder.getRoot().getAbsolutePath();
        String secretDir = path + File.separatorChar + SECRET_NAME;
        File legacyFile = new File(secretDir, LEGACY_FILE_NAME);

        JsonIOUtils.writeObject(secretDir, LEGACY_FILE_NAME, legacyCacheSecretInfo());
        assertTrue(JsonIOUtils.exists(secretDir, LEGACY_FILE_NAME));
        byte[] legacyBytes = Files.readAllBytes(legacyFile.toPath());

        // 1) 旧文件不参与读取：缓存未命中，而不是读取/解密/删除
        FileCacheSecretStoreStrategy reader = newStrategy(path);
        reader.init();
        assertNull(reader.getCacheSecretInfo(SECRET_NAME));
        assertTrue("legacy cache file must be kept", JsonIOUtils.exists(secretDir, LEGACY_FILE_NAME));
        assertArrayEquals("legacy cache file must be untouched",
                legacyBytes, Files.readAllBytes(legacyFile.toPath()));

        // 2) 重新拉取后写入新文件，旧文件仍原样保留（降级 2.0.2 时仍可用）
        FileCacheSecretStoreStrategy writer = newStrategy(path);
        writer.init();
        writer.storeSecret(newCacheSecretInfo());
        assertTrue(JsonIOUtils.exists(secretDir, NEW_FILE_NAME));
        assertArrayEquals("legacy cache file must stay untouched after store",
                legacyBytes, Files.readAllBytes(legacyFile.toPath()));

        FileCacheSecretStoreStrategy newReader = newStrategy(path);
        newReader.init();
        CacheSecretInfo cached = newReader.getCacheSecretInfo(SECRET_NAME);
        assertNotNull(cached);
        assertEquals(SECRET_VALUE, cached.getSecretInfo().getSecretValue());
    }

    @Test
    public void testCorruptNewCacheIsDiscardedAndLegacyUntouched() throws Exception {
        String path = tempFolder.getRoot().getAbsolutePath();
        String secretDir = path + File.separatorChar + SECRET_NAME;
        File legacyFile = new File(secretDir, LEGACY_FILE_NAME);

        JsonIOUtils.writeObject(secretDir, LEGACY_FILE_NAME, legacyCacheSecretInfo());
        byte[] legacyBytes = Files.readAllBytes(legacyFile.toPath());
        JsonIOUtils.writeObject(secretDir, NEW_FILE_NAME, tamperedCacheSecretInfo());
        assertTrue(JsonIOUtils.exists(secretDir, NEW_FILE_NAME));

        FileCacheSecretStoreStrategy reader = newStrategy(path);
        reader.init();
        assertNull("tampered new cache must be treated as a miss",
                reader.getCacheSecretInfo(SECRET_NAME));
        assertFalse("tampered new cache file should be removed",
                JsonIOUtils.exists(secretDir, NEW_FILE_NAME));
        assertArrayEquals("legacy cache file must stay untouched",
                legacyBytes, Files.readAllBytes(legacyFile.toPath()));

        // 重新拉取写入合法新文件后，可正常命中
        FileCacheSecretStoreStrategy writer = newStrategy(path);
        writer.init();
        writer.storeSecret(newCacheSecretInfo());
        FileCacheSecretStoreStrategy newReader = newStrategy(path);
        newReader.init();
        CacheSecretInfo cached = newReader.getCacheSecretInfo(SECRET_NAME);
        assertNotNull(cached);
        assertEquals(SECRET_VALUE, cached.getSecretInfo().getSecretValue());
    }

    @Test
    public void testNewAndLegacyFilesCoexist() throws Exception {
        String path = tempFolder.getRoot().getAbsolutePath();
        String secretDir = path + File.separatorChar + SECRET_NAME;
        File legacyFile = new File(secretDir, LEGACY_FILE_NAME);

        FileCacheSecretStoreStrategy writer = newStrategy(path);
        writer.init();
        writer.storeSecret(newCacheSecretInfo());
        JsonIOUtils.writeObject(secretDir, LEGACY_FILE_NAME, legacyCacheSecretInfo());
        byte[] legacyBytes = Files.readAllBytes(legacyFile.toPath());

        FileCacheSecretStoreStrategy reader = newStrategy(path);
        reader.init();
        CacheSecretInfo cached = reader.getCacheSecretInfo(SECRET_NAME);
        assertNotNull(cached);
        assertEquals("new cache file must take precedence", SECRET_VALUE,
                cached.getSecretInfo().getSecretValue());
        assertArrayEquals("legacy cache file must stay untouched",
                legacyBytes, Files.readAllBytes(legacyFile.toPath()));
    }

    @Test
    public void testNewCacheReadIoErrorKeepsFile() throws Exception {
        String path = tempFolder.getRoot().getAbsolutePath();
        String secretDir = path + File.separatorChar + SECRET_NAME;

        // 用“新文件名位置是目录”稳定制造读 IOException（Is a directory）
        File blocked = new File(secretDir, NEW_FILE_NAME);
        assertTrue(blocked.mkdirs());

        FileCacheSecretStoreStrategy reader = newStrategy(path);
        reader.init();
        assertNull(reader.getCacheSecretInfo(SECRET_NAME));
        assertTrue("IO read error must keep the cache path for the next attempt",
                blocked.exists());
    }

    @Test
    public void testTruncatedCacheIsDiscarded() throws Exception {
        String path = tempFolder.getRoot().getAbsolutePath();
        String secretDir = path + File.separatorChar + SECRET_NAME;
        assertTrue(new File(secretDir).mkdirs());
        File truncated = new File(secretDir, NEW_FILE_NAME);
        Files.write(truncated.toPath(),
                "{\"secretInfo\":{\"secretName\":\"x\",\"secretVal".getBytes(StandardCharsets.UTF_8));

        FileCacheSecretStoreStrategy reader = newStrategy(path);
        reader.init();
        assertNull("truncated JSON must be treated as invalid cache",
                reader.getCacheSecretInfo(SECRET_NAME));
        assertFalse("truncated cache file should be removed", truncated.exists());
    }

    @Test
    public void testJsonIoRoundTripAndWriteFailure() throws Exception {
        File dir = tempFolder.newFolder("jsonio");
        CacheSecretInfo info = newCacheSecretInfo();

        JsonIOUtils.writeObject(dir.getAbsolutePath(), "sample.json", info);
        CacheSecretInfo read = JsonIOUtils.readObject(dir.getAbsolutePath(), "sample.json", CacheSecretInfo.class);
        assertEquals(SECRET_VALUE, read.getSecretInfo().getSecretValue());

        // 父路径是普通文件时写入必须抛异常，不能被静默吞掉
        File notADirectory = new File(dir, "not-a-directory");
        assertTrue(notADirectory.createNewFile());
        try {
            JsonIOUtils.writeObject(notADirectory.getAbsolutePath(), "sample.json", info);
            fail("writing under a regular file must fail");
        } catch (RuntimeException expected) {
            // expected
        }
    }

    @Test
    public void testStructurallyTruncatedCacheIsDiscarded() throws Exception {
        String path = tempFolder.getRoot().getAbsolutePath();
        String secretDir = path + File.separatorChar + SECRET_NAME;
        assertTrue(new File(secretDir).mkdirs());
        File truncated = new File(secretDir, NEW_FILE_NAME);
        // 截断在结构中间 → Gson 抛 EOFException（而非 MalformedJsonException），
        // 必须同样判为内容非法并删除
        Files.write(truncated.toPath(),
                "{\"secretInfo\":{\"secretName\":\"x\"".getBytes(StandardCharsets.UTF_8));

        FileCacheSecretStoreStrategy reader = newStrategy(path);
        reader.init();
        assertNull("structurally truncated JSON must be treated as invalid cache",
                reader.getCacheSecretInfo(SECRET_NAME));
        assertFalse("structurally truncated cache file should be removed", truncated.exists());
    }

    @Test
    public void testSecretInfoSerialVersionUIDIsStable() {
        // 钉住 2.0.2 的默认 UID
        assertEquals(182379280405454824L,
                ObjectStreamClass.lookup(SecretInfo.class).getSerialVersionUID());
    }
}
