# ASG 控制台 HTTPS 端口配置（wrapper 读取，改 PORT 后 restart 服务生效）
# PORT: 对外 HTTPS 监听端口
PORT=__HTTPS_PORT__
# BACKEND: 内部转发目标（kind NodePort，安装时自动探测写入，一般勿改）
BACKEND=__BACKEND__
