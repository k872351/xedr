xedr 部署手册
面向运维：把控制台与 Agent 装到可用状态。默认环境为 Windows Server / Windows 本机；Linux 终端仅涉及 Agent 安装。
相关补充：docs/使用手册.md（数据库与依赖细节）、deploy/README.md（公网反代）、agent_admin/README.md（独立部署说明）。
agent_admin.zip需要解压，然后在执行脚本文件

1. 组件与端口
组件	必须	说明
Python 3.11+ + edr_server.py	是	管理台与 API，默认 8100
前端产物 agent_admin/dist	是	未构建时根路径会提示「前端尚未构建」
SQLite（reports/）	是	Agent 注册、账号、安装包缓存等
MySQL 8 / MariaDB	生产推荐	管理数据；未启用时可用纯 SQLite
Redis	可选	缓存加速
Elasticsearch	可选	检索增强
Go 1.22+	按需	服务端「重新构建 Agent」或打 Linux 包时需要
Node.js（含 npm）	改 UI 时	npm run build 产出前端
访问地址：http://<服务器IP>:8100/
健康检查：GET /health/live、GET /health/ready

2. 最小部署（本机可用）
在仓库根目录执行：

cd d:\web\edr

# 1) Python 依赖
pip install -r requirements.txt

# 2) 前端（首次或改过 UI 后）
cd agent_admin
npm install --registry=https://registry.npmmirror.com
npm run build
cd ..

# 3) Agent 二进制（若尚无 agent\forensic-agent.exe）
python scripts\build_agent.py

# 4) 启动
python edr_server.py --port 8100
浏览器打开 http://127.0.0.1:8100/。

常用启动参数：

python edr_server.py --host 0.0.0.0 --port 8100
python edr_server.py --reload          # 开发热重载
python edr_server.py --reset-admin     # 重置管理员密码（打印到控制台）
环境变量：EDR_HOST、EDR_PORT、EDR_BOOTSTRAP_ADMIN_PASSWORD（指定首次 admin 密码）。

3. 首次登录
账号体系独立，库文件：reports/edr_users.db（与分析平台账号不通）。
首次启动若无用户，会创建 admin，且要求首次登录改密。
初始密码写入 data/bootstrap_admin.txt（也可事先设置 EDR_BOOTSTRAP_ADMIN_PASSWORD）。
忘记密码：python edr_server.py --reset-admin，新临时密码打印到 stdout。
密码要求：至少 8 位，字母 / 数字 / 符号至少两类。
角色：admin（全权限）、analyst（分析处置）、readonly（只读）。
登录后请先到 平台配置 → 账号管理 按需创建分析员 / 只读账号。

4. 配置文件（生产建议）
cd config
copy db_config.example.json db_config.json
copy ai_config.example.json ai_config.json
文件	用途
config/db_config.json	MySQL / Redis / ES
config/ai_config.json	大模型
config/platform_settings.json	平台通用项（可选）
敏感文件勿提交 Git： db_config.json、ai_config.json、config/platform_secret.key、data/bootstrap_admin.txt。

4.1 MySQL（可选但推荐）
建库（示例）：
CREATE DATABASE IF NOT EXISTS forensic_platform
  DEFAULT CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

CREATE USER IF NOT EXISTS 'forensic_app'@'localhost' IDENTIFIED BY '请换成强密码';
GRANT ALL PRIVILEGES ON forensic_platform.* TO 'forensic_app'@'localhost';
FLUSH PRIVILEGES;
编辑 config/db_config.json，将 MySQL enabled 设为 true，填入连接信息。
说明：启用 MySQL 后，默认 strict：连不上库时不会静默退回 SQLite，接口可能返回 503。Agent 注册/心跳等节点状态仍使用本机 SQLite（reports/agents.db），多实例不会自动共享 Agent 状态。

4.2 Redis / ES（可选）
按 db_config.example.json 启用即可。Redis 不可用时功能降级为无缓存；ES 用于检测语料等增强能力。

5. 配置 Agent 回连地址（必做）
安装包会内嵌「平台接入地址」。未配置或地址非法时，不能生成安装包。

登录管理员账号。
打开 平台配置 → 接入与模型（或 部署运营 页「修改地址」）。
填写终端能访问到的地址，例如：http://192.168.8.21:8100。
保存。
规则要点：

必须是 http:// 或 https://。
禁止 127.0.0.1 / localhost（终端无法回连）。
填局域网 IP、域名或经反代后的公网 HTTPS 地址。
6. 下载与安装 Agent
入口：部署运营。

6.1 Windows
选择架构（x64 / x86 / ARM64）。
确认发布状态通过后，点击 下载 Windows 安装包（ZIP）。
在目标机解压。
以管理员身份运行 install.vbs（也可用 install.bat / Install-GUI.ps1）。
查看同目录 install.log；服务名 ForensicAgent 应自动启动。
安装目录：%ProgramData%\ForensicAgent\。
卸载：管理员运行 uninstall.bat。
说明：当前标准分发为 ZIP + 脚本安装；MSI / Setup 独立验收未完成时控制台不提供 MSI 下载。

6.2 Linux
在部署页按架构下载 .tar.gz（x64 / ARM64 / LoongArch64 / RISC-V64）。
在目标机：
tar -xzf ForensicAgent_*.tar.gz
cd forensic-agent-linux
sudo ./install.sh
systemctl status forensic-agent
二进制：/opt/forensic-agent/forensic-agent
状态目录：/var/lib/forensic-agent
卸载：sudo ./uninstall.sh
服务端现场编译 Linux 包需要本机已安装 Go。

6.3 接入密钥与终端凭据
概念	说明
接入密钥（enroll key）	写入安装包 agent.json 的 token，用于首次注册
专属凭据	注册成功后按终端签发，库内仅存哈希
共享密钥策略	部署运营 → 终端凭据 / 共享密钥：可禁止仍用共享密钥的老终端上报业务数据
轮换接入密钥	部署页或平台配置中操作；旧安装包失效，需重新下载部署
上线确认四步（部署页「上线诊断」）：服务运行 → 注册成功 → 心跳正常 → 首批采集。

7. 生产对外发布（反代）
不要把 Uvicorn 0.0.0.0:8100 直接暴露公网。推荐 Nginx / Caddy 终止 TLS，反代到本机 8100。示例见 deploy/nginx.conf.example、deploy/Caddyfile.example。

$env:FORENSIC_TRUST_PROXY="1"
$env:FORENSIC_TRUSTED_PROXIES="127.0.0.1,::1"
uvicorn edr_server:app --host 127.0.0.1 --port 8100
可选：EDR_REQUIRE_HTTPS=1 强制 HTTPS。

8. 目录与数据（运维常查）
路径	内容
reports/agents.db	Agent、心跳、命令、agent_meta（接入地址/密钥）
reports/edr_users.db	控制台账号与会话
reports/agent_packages/	Windows ZIP 缓存
reports/agent_linux/	Linux 包与二进制缓存
agent/forensic-agent.exe	Windows Agent 构建产物
agent_admin/dist/	前端静态资源
data/bootstrap_admin.txt	首次 admin 初始密码（部署后应妥善保管或删除）
ioc_data.db	威胁情报库（可用环境变量 FORENSIC_IOC_DB 改路径）
9. 升级与回滚建议
停服务前备份 reports/、config/*.json、data/、ioc_data.db。
更新代码后执行 pip install -r requirements.txt，如有前端改动则 npm run build。
重启 python edr_server.py。
Agent 大版本升级：在 部署运营 重新下载安装包覆盖安装，或使用 灰度升级 推送。
回滚：还原备份目录与上一版二进制/前端 dist 后重启。
10. 常见问题
现象	处理
打开页面提示前端未构建	在 agent_admin 执行 npm run build
无法下载安装包	检查是否管理员、是否已配置非 localhost 的接入地址、发布状态是否通过
Agent 装上但控制台无终端	检查目标机能否访问接入地址、防火墙、服务是否运行、部署页上线诊断
轮换密钥后旧终端不上线	需用新安装包重装；或确认共享密钥策略是否误关
登录提示过期	重新登录；会话默认约 12 小时，空闲约 120 分钟
MySQL 启用后接口 503	检查 db_config.json 连通性与账号权限
质量自检（可选）：.\scripts\check-edr.ps1
