package firstparty

import "os"

// Getenv 是默认的环境变量读取函数。
func Getenv(name string) string { return os.Getenv(name) }
