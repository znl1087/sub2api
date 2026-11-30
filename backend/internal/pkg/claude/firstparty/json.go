package firstparty

import "github.com/tidwall/sjson"

// setRaw 把 raw 写进 path（sjson 路径语法）。
func setRaw(body []byte, path string, raw []byte) ([]byte, error) {
	return sjson.SetRawBytes(body, path, raw)
}

// setValue 把 value 写进 path。
func setValue(body []byte, path string, value any) ([]byte, error) {
	return sjson.SetBytes(body, path, value)
}

// deletePath 删掉 path。
func deletePath(body []byte, path string) ([]byte, error) {
	return sjson.DeleteBytes(body, path)
}
