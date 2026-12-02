// Command tongle（通了）是一个面向大学生的多设备互联体检工具。
package main

import (
	"os"

	"github.com/lllujohn/tongle/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}
