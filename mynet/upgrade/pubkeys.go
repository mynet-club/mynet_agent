package upgrade

// TrustedReleasePublicKeys 客户端编译期内嵌的受信任发布公钥（Base64 32B Ed25519）。
//
// 密钥管理规范：
//   - 私钥仅存放在构建机 192.168.100.20:/opt/secrets/mynet-release-signing/ed25519.key
//     并离线冷备，绝不入 Git 仓库。
//   - 此处可同时保留 2 把公钥（主钥 + 轮换备用钥），密钥轮换期间新旧版本均可平滑验签。
var TrustedReleasePublicKeys = []string{
	// 主公钥（key_id=7785d077，2026-12-12 于 192.168.100.20:/opt/secrets/mynet-release-signing 生成）
	"dIvXqA8X8o5i27n5UVAQ9fox5ma0o0T3K4rzVwOnPis=",
}
