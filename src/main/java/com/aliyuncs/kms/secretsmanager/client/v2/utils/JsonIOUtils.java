package com.aliyuncs.kms.secretsmanager.client.v2.utils;

import com.google.gson.GsonBuilder;
import com.google.gson.JsonIOException;
import com.google.gson.JsonSyntaxException;
import com.google.gson.stream.MalformedJsonException;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;

public class JsonIOUtils {

    private JsonIOUtils() {
        // do nothing
    }

    /**
     * 读 JSON 失败的统一异常，{@link #isIoFailure()} 用于区分环境 IO 故障与内容非法。
     */
    public static class JsonReadException extends RuntimeException {

        private final boolean ioFailure;

        public JsonReadException(boolean ioFailure, Throwable cause) {
            super(cause.getMessage(), cause);
            this.ioFailure = ioFailure;
        }

        public boolean isIoFailure() {
            return ioFailure;
        }
    }

    public static <T> T readObject(String filePath, String fileName, Class<T> type) {
        File file = ConfigUtils.getFileByPath(filePath + File.separatorChar + fileName);
        if (file == null || !file.exists()) {
            try (InputStream in = ConfigUtils.class.getClassLoader().getResourceAsStream(filePath);
                 BufferedReader reader = in == null ? null : new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))
            ) {
                if (reader == null) {
                    return null;
                }
                T json = new GsonBuilder().setPrettyPrinting().create().fromJson(reader, type);
                return json;
            } catch (IOException e) {
                CommonLogger.getCommonLogger(CacheClientConstant.MODE_NAME).errorf("action:readObject", e);
                throw new JsonReadException(true, e);
            } catch (RuntimeException e) {
                CommonLogger.getCommonLogger(CacheClientConstant.MODE_NAME).errorf("action:readObject", e);
                throw new JsonReadException(isIoFailure(e), e);
            }
        } else {
            try (BufferedReader reader = Files.newBufferedReader(file.toPath(), StandardCharsets.UTF_8)) {
                T json = new GsonBuilder().setPrettyPrinting().create().fromJson(reader, type);
                return json;
            } catch (IOException e) {
                CommonLogger.getCommonLogger(CacheClientConstant.MODE_NAME).errorf("action:readObject", e);
                throw new JsonReadException(true, e);
            } catch (RuntimeException e) {
                CommonLogger.getCommonLogger(CacheClientConstant.MODE_NAME).errorf("action:readObject", e);
                throw new JsonReadException(isIoFailure(e), e);
            }
        }
    }

    /**
     * Gson 会用 JsonSyntaxException 包装两类问题：JSON 语法错误（cause 为
     * MalformedJsonException 或 EOFException，即文件被截断）和部分底层 IO 故障
     * （cause 为普通 IOException，如 "Is a directory"）。仅前者属于内容非法，
     * 后者仍需按环境 IO 故障保留文件。
     */
    private static boolean isIoFailure(Throwable throwable) {
        for (Throwable cause = throwable; cause != null; cause = cause.getCause()) {
            if (cause instanceof JsonIOException) {
                return true;
            }
            if (cause instanceof JsonSyntaxException) {
                Throwable inner = cause.getCause();
                if (inner instanceof MalformedJsonException || inner instanceof EOFException) {
                    return false;
                }
                if (inner instanceof IOException) {
                    return true;
                }
                return false;
            }
        }
        for (Throwable cause = throwable; cause != null; cause = cause.getCause()) {
            if (cause instanceof IOException) {
                return true;
            }
        }
        return false;
    }

    public static <T> void writeObject(String filePath, String fileName, T t) {
        String secretJSON = new GsonBuilder().setPrettyPrinting().create().toJson(t);
        File file = new File(filePath);
        if (!file.exists()) {
            file.mkdirs();
        }
        file = new File(filePath + File.separatorChar + fileName);
        try (BufferedWriter writer = Files.newBufferedWriter(file.toPath(), StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING)) {
            writer.write(secretJSON);
        } catch (IOException e) {
            CommonLogger.getCommonLogger(CacheClientConstant.MODE_NAME).errorf("action:writeObject", e);
            throw new RuntimeException(e);
        }
    }

    public static boolean exists(String filePath, String fileName) {
        File file = new File(filePath + File.separatorChar + fileName);
        return file.exists();
    }

    public static void delete(String filePath, String fileName) {
        File file = new File(filePath + File.separatorChar + fileName);
        file.delete();
    }
}
