"""
密码工程实验 - Cryptomator 加密存储原理复现
对应 Cryptomator Security Architecture 官方文档
https://docs.cryptomator.org/security/architecture/

运行环境：pip install cryptography pycryptodome
"""

import os, hashlib, hmac, json, base64, struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.backends import default_backend
from Crypto.Cipher import AES as AES_SIV_LIB

# ── 颜色输出辅助 ──────────────────────────────────────────────
BOLD  = "\033[1m";  RESET = "\033[0m"
GREEN = "\033[92m"; BLUE  = "\033[94m"
CYAN  = "\033[96m"; YEL   = "\033[93m"
RED   = "\033[91m"

def title(s):  print(f"\n{BOLD}{BLUE}{'─'*60}{RESET}\n{BOLD}{BLUE} {s}{RESET}\n{BOLD}{BLUE}{'─'*60}{RESET}")
def step(s):   print(f"\n{BOLD}{CYAN}▶ {s}{RESET}")
def ok(s):     print(f"  {GREEN}✓ {s}{RESET}")
def info(s):   print(f"  {YEL}  {s}{RESET}")
def show(k,v): print(f"  {BOLD}{k:<28}{RESET} {v}")

# ═══════════════════════════════════════════════════════════════
# 第一层：密钥派生 KEK（scrypt）
# 用户密码 → KEK → 解密 Masterkey
# ═══════════════════════════════════════════════════════════════
title("第一层：KEK 派生（scrypt）")
step("用户输入密码，通过 scrypt 派生 KEK（Key Encryption Key）")

PASSWORD   = b"MyStrongPassword123"
SCRYPT_SALT = os.urandom(32)                  # 真实场景存在 masterkey.cryptomator 里
N, r, p    = 32768, 8, 1                      # Cryptomator 默认参数

kdf = Scrypt(salt=SCRYPT_SALT, length=32, n=N, r=r, p=p, backend=default_backend())
KEK = kdf.derive(PASSWORD)

show("密码（明文）:", PASSWORD.decode())
show("scrypt Salt:", SCRYPT_SALT.hex()[:32] + "...")
show("scrypt N/r/p:", f"{N} / {r} / {p}  (cost factor)")
show("KEK（32字节）:", KEK.hex())
info("→ scrypt 是故意慢的 KDF，N=32768 意味着暴力破解成本极高")
info("→ 对比 TLS 1.3 的 HKDF：HKDF 快（流量密钥频繁派生），scrypt 慢（密码保护）")

# ═══════════════════════════════════════════════════════════════
# 第二层：Masterkey 保护（AES Key Wrap, RFC 3394）
# ═══════════════════════════════════════════════════════════════
title("第二层：双 Masterkey 生成 + AES Key Wrap 保护")
step("生成两个 Masterkey（CSPRNG），用 KEK 做 AES Key Wrap 封装")

ENCRYPTION_MASTERKEY = os.urandom(32)   # 用于文件内容加密
MAC_MASTERKEY        = os.urandom(32)   # 用于文件认证（HMAC / GCM AAD）

show("encryptionMasterKey:", ENCRYPTION_MASTERKEY.hex())
show("macMasterKey:",        MAC_MASTERKEY.hex())
info("→ 双 masterkey 设计：加密密钥与认证密钥分离，对应 TLCP 的双证书思路")

# AES Key Wrap（RFC 3394）
# Python cryptography 库实现
from cryptography.hazmat.primitives.keywrap import aes_key_wrap, aes_key_unwrap

WRAPPED_ENC_KEY = aes_key_wrap(KEK, ENCRYPTION_MASTERKEY, default_backend())
WRAPPED_MAC_KEY = aes_key_wrap(KEK, MAC_MASTERKEY,        default_backend())

show("wrappedEncryptionKey:", WRAPPED_ENC_KEY.hex())
show("wrappedMacKey:",        WRAPPED_MAC_KEY.hex())
ok("AES Key Wrap 完成，masterkey 安全存储在 masterkey.cryptomator")

# 模拟 masterkey.cryptomator 文件内容
masterkey_json = {
    "version": 999,
    "scryptSalt":      base64.b64encode(SCRYPT_SALT).decode(),
    "scryptCostParam": N,
    "scryptBlockSize": r,
    "primaryMasterKey": base64.b64encode(WRAPPED_ENC_KEY).decode(),
    "hmacMasterKey":    base64.b64encode(WRAPPED_MAC_KEY).decode(),
}
step("masterkey.cryptomator 文件内容（模拟）:")
print("  " + json.dumps(masterkey_json, indent=4).replace("\n", "\n  "))

# 验证：解包还原
UNWRAPPED_ENC = aes_key_unwrap(KEK, WRAPPED_ENC_KEY, default_backend())
assert UNWRAPPED_ENC == ENCRYPTION_MASTERKEY
ok("KEK 解包验证：还原的 encryptionMasterKey 与原始一致 ✓")

# ═══════════════════════════════════════════════════════════════
# 第三层：文件头加密（File Header Encryption）
# ═══════════════════════════════════════════════════════════════
title("第三层：文件头加密（AES-256-GCM）")
step("每个文件单独生成 contentKey，用 encryptionMasterKey 加密文件头")

# 文件头结构：12B nonce + 40B ciphertext + 16B tag = 68B
HEADER_NONCE  = os.urandom(12)          # 每次加密随机生成
CONTENT_KEY   = os.urandom(32)          # 每个文件独立的内容密钥
RESERVED      = b'\xff' * 8             # 8字节保留（原用于文件大小）
HEADER_PLAIN  = RESERVED + CONTENT_KEY  # 40字节明文载荷

aesgcm = AESGCM(ENCRYPTION_MASTERKEY)
HEADER_CIPHER = aesgcm.encrypt(HEADER_NONCE, HEADER_PLAIN, None)  # ciphertext+tag
HEADER_CT     = HEADER_CIPHER[:-16]    # 前40字节密文
HEADER_TAG    = HEADER_CIPHER[-16:]    # 后16字节GCM tag

FILE_HEADER = HEADER_NONCE + HEADER_CIPHER  # 完整68字节文件头

show("headerNonce（12B）:",  HEADER_NONCE.hex())
show("contentKey（32B）:",   CONTENT_KEY.hex())
show("header 密文（40B）:",  HEADER_CT.hex())
show("GCM tag（16B）:",      HEADER_TAG.hex())
show("完整 fileHeader（68B）:", FILE_HEADER.hex()[:64] + "...")
info("→ 每个文件都有独立的 contentKey，masterkey 泄露后单文件仍需破解其 contentKey")
info("→ GCM tag 保证文件头完整性，篡改任意字节都会在解密时被检测")

# 解密文件头（验证）
HEADER_DEC = aesgcm.decrypt(HEADER_NONCE, HEADER_CIPHER, None)
assert HEADER_DEC[8:] == CONTENT_KEY
ok("文件头解密验证：还原的 contentKey 与原始一致 ✓")

# ═══════════════════════════════════════════════════════════════
# 第四层：文件内容加密（Chunked AES-256-GCM）
# ═══════════════════════════════════════════════════════════════
title("第四层：文件内容分块加密（Chunked AES-256-GCM）")
step("明文按 32KB 分块，每块独立 nonce + AES-GCM，AAD 包含块号和 headerNonce")

PLAINTEXT = b"Hello Cryptomator! " * 100  # 模拟文件内容
CHUNK_SIZE = 32 * 1024                    # 32 KiB

content_aesgcm = AESGCM(CONTENT_KEY)
cleartext_chunks = [PLAINTEXT[i:i+CHUNK_SIZE] for i in range(0, len(PLAINTEXT), CHUNK_SIZE)]

ciphertext_chunks = []
for i, chunk in enumerate(cleartext_chunks):
    chunk_nonce = os.urandom(12)
    # AAD = 块号(8字节大端) + headerNonce（绑定到此文件头，防止跨文件块重组攻击）
    aad = struct.pack('>Q', i) + HEADER_NONCE
    cipher_payload = content_aesgcm.encrypt(chunk_nonce, chunk, aad)
    ciphertext_chunks.append(chunk_nonce + cipher_payload)

CIPHERTEXT_CONTENT = b''.join(ciphertext_chunks)

show("明文大小:",      f"{len(PLAINTEXT)} 字节")
show("块数:",          f"{len(cleartext_chunks)} 块")
show("每块结构:",      "12B nonce + N*encrypted + 16B GCM tag")
show("密文总大小:",    f"{len(CIPHERTEXT_CONTENT)} 字节（每块膨胀 12+16=28B）")
info("→ AAD 包含块号，防止攻击者把不同块重新排序（reordering attack）")
info("→ AAD 包含 headerNonce，防止把别的文件的 chunk 插入（cross-file attack）")
info("→ 对比 TLCP/TLS 的 sequence number：保护记录顺序的思路相同")

# 解密第一块验证
first_chunk = ciphertext_chunks[0]
chunk_nonce = first_chunk[:12]
chunk_ct    = first_chunk[12:]
aad         = struct.pack('>Q', 0) + HEADER_NONCE
recovered   = content_aesgcm.decrypt(chunk_nonce, chunk_ct, aad)
assert recovered == cleartext_chunks[0]
ok("第一块解密验证：还原内容与明文完全一致 ✓")

# ═══════════════════════════════════════════════════════════════
# 第五层：文件名加密（AES-SIV）
# ═══════════════════════════════════════════════════════════════
title("第五层：文件名加密（AES-SIV + Base64URL + .c9r）")
step("文件名用 AES-SIV 加密，父目录 ID 作为 AAD（防止文件被静默移动到其他目录）")

# AES-SIV 需要 64 字节密钥 = 32B encKey + 32B macKey
try:
    from Crypto.Cipher import AES
    SIV_KEY = ENCRYPTION_MASTERKEY + MAC_MASTERKEY  # 64字节

    PARENT_DIR_ID = b""                          # 根目录 dirId 为空字符串
    FILENAME      = "secret_document.pdf"

    siv = AES.new(SIV_KEY, AES.MODE_SIV)
    siv.update(PARENT_DIR_ID)                    # AAD = 父目录 ID
    ct, tag = siv.encrypt_and_digest(FILENAME.encode())
    ENCRYPTED_NAME = base64.urlsafe_b64encode(tag + ct).decode() + ".c9r"

    show("明文文件名:",    FILENAME)
    show("父目录 ID:",     repr(PARENT_DIR_ID) + "（根目录）")
    show("SIV tag（16B）:", tag.hex())
    show("加密后文件名:",  ENCRYPTED_NAME[:40] + "...")
    info("→ AES-SIV 的特点：即使相同明文+相同密钥，不同 AAD（父目录 ID）得到不同密文")
    info("→ 移动文件到其他目录会导致文件名解密失败，防止静默迁移攻击")
    info("→ 所有加密文件名都用 .c9r 后缀，目录结构看不出任何明文信息")

    # 解密验证
    siv2 = AES.new(SIV_KEY, AES.MODE_SIV)
    siv2.update(PARENT_DIR_ID)
    raw = base64.urlsafe_b64decode(ENCRYPTED_NAME.replace(".c9r","") + "==")
    recovered_name = siv2.decrypt_and_verify(raw[16:], raw[:16])
    assert recovered_name.decode() == FILENAME
    ok("文件名解密验证：还原文件名与原始一致 ✓")

except ImportError:
    info("（AES-SIV 需要 pycryptodome，跳过此步骤）")

# ═══════════════════════════════════════════════════════════════
# 第六层：目录 ID 哈希 → 存储路径
# ═══════════════════════════════════════════════════════════════
title("第六层：目录 ID → 存储路径（AES-SIV + SHA-1 + Base32）")
step("每个目录有唯一 dirId，通过哈希映射到密文存储路径（目录结构扁平化）")

import base64 as b64

DIR_ID       = "ce976f7a-7b92-4cc0-b4c1-c74a6aa17cf5"  # 随机 UUID
VAULT_ROOT   = "/path/to/vault"

try:
    siv3 = AES.new(SIV_KEY, AES.MODE_SIV)
    siv3.update(b"")
    encrypted_dir_id_ct, encrypted_dir_id_tag = siv3.encrypt_and_digest(DIR_ID.encode())
    encrypted_dir_id = encrypted_dir_id_tag + encrypted_dir_id_ct

    dir_id_hash  = hashlib.sha1(encrypted_dir_id).digest()
    dir_id_b32   = base64.b32encode(dir_id_hash).decode().rstrip("=")
    dir_path     = f"{VAULT_ROOT}/d/{dir_id_b32[:2]}/{dir_id_b32[2:]}"

    show("dirId (UUID):",    DIR_ID)
    show("SHA-1 hash:",      dir_id_hash.hex())
    show("Base32 encoded:",  dir_id_b32)
    show("密文存储路径:",     dir_path)
    info("→ 无论明文目录层级多深，密文目录始终是两层扁平结构（d/XX/YYYY...）")
    info("→ 攻击者无法从密文目录结构推断出原始目录层次关系")

except Exception as e:
    info(f"（跳过：{e}）")

# ═══════════════════════════════════════════════════════════════
# 综合对比：存储层 vs 传输层加密
# ═══════════════════════════════════════════════════════════════
title("综合对比：存储层加密 vs 传输层加密（TLCP/TLS）")

rows = [
    ("目标威胁",      "云存储服务商/硬盘被盗/操作系统漏洞",     "网络嗅探/中间人攻击/HNDL攻击"),
    ("密钥来源",      "用户密码 → scrypt → KEK → Masterkey",    "ECDHE/ML-KEM 密钥协商"),
    ("密钥派生",      "scrypt（慢，防暴力破解）",                "HKDF（快，用于流量密钥派生）"),
    ("对称加密",      "AES-256-GCM（每文件独立 contentKey）",    "AES-256-GCM / SM4-GCM"),
    ("认证完整性",    "GCM tag + AES-SIV（文件名）",             "GCM tag + Finished MAC"),
    ("密钥分层",      "密码→KEK→Masterkey→ContentKey（4层）",    "PreMaster→Master→子密钥（3层）"),
    ("前向保密",      "无（masterkey 固定，密码泄露全军覆没）",   "有（ECDHE/ML-KEM 临时密钥）"),
    ("抗量子",        "AES-256 GCM 本身抗量子，但 scrypt 无关",  "混合 ML-KEM 提供抗量子保护"),
    ("文件名保护",    "AES-SIV 加密（文件名不可见）",             "SNI 明文（TLS 1.3 有 ECH 草案）"),
]

print(f"\n  {'特性':<14} {'Cryptomator（存储层）':<42} {'TLCP/TLS（传输层）'}")
print(f"  {'─'*14} {'─'*42} {'─'*32}")
for k, v1, v2 in rows:
    print(f"  {k:<14} {v1:<42} {v2}")

print(f"\n{BOLD}{GREEN}所有实验步骤运行完成！{RESET}")
print(f"  本实验复现了 Cryptomator 官方安全架构文档中的全部核心密码学操作。\n")
