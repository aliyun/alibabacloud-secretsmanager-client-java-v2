# Changelog

### Release 2.0.3 (December 3, 2026)
* Upgrade file cache encryption to AES-256-GCM, with keys derived by PBKDF2-SHA256 (200,000 iterations)
* Upgrade file cache format to `002` (`stage_<stage>_v002.json`); legacy files are ignored and left untouched, and the first access after upgrade refetches from KMS
* Harden cache I/O: UTF-8 writes, write failures are logged instead of silently dropped, corrupt files are discarded and refetched, and the file cache works on JDK 17+ without `--add-opens`
* Make `token_path` optional for ACK OIDC JWT authentication; the in-cluster service account token is used by default
* Upgrade SDK version to 2.0.3

### Release 2.0.2 (November 11, 2026)
* Upgrade SDK version to 2.0.2
* Add cloud-native authentication: ECS instance identity, ACK OIDC JWT, and ClientKey
* Add bearer-token based GetSecretValue with request signing
* Refine cross-region failover to trigger only on connection-related exceptions
* Add documentation for cloud-native authentication configuration

### Release 2.0.1 (September 28, 2026)
* Patch security vulnerabilities in tea and tea-openapi dependencies

### Release 2.0.0 (November 5, 2025)
* Initial release of Alibaba Secrets Manager Client V2 for Java
* Support for multiple authentication methods including AK/SK, ECS RAM Role, and OIDC Role ARN
* Memory and file-based caching mechanisms for improved performance
* Cross-region disaster recovery support
* Default backoff strategy with customizable options
* Support for Aliyun default credential chain
