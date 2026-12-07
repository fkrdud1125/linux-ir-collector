// elfrefs reads executable references without running the examined file.
package main

import (
	"bufio"
	"bytes"
	"debug/elf"
	"fmt"
	"io"
	"os"
	"strings"
)

const version = "1.0.0"

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println("ir-elfrefs", version)
		return
	}
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "Usage: ir-elfrefs PATH")
		os.Exit(2)
	}
	if err := readReferences(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func printReference(kind, value string) {
	if value == "" {
		return
	}
	if strings.ContainsAny(value, "\r\n\t") {
		fmt.Printf("unusual_reference\t%q\n", value)
		return
	}
	fmt.Printf("%s\t%s\n", kind, value)
}

func readReferences(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	reader := bufio.NewReaderSize(file, 4096)
	magic, _ := reader.Peek(4)
	if bytes.HasPrefix(magic, []byte("#!")) {
		line, _ := reader.ReadSlice('\n')
		fields := strings.Fields(string(line[2:]))
		if len(fields) > 0 {
			printReference("interpreter", fields[0])
		}
		if len(fields) > 1 {
			printReference("shebang_arguments", strings.Join(fields[1:], " "))
		}
		return nil
	}
	if string(magic) != elf.ELFMAG {
		printReference("format", "no ELF or shebang references")
		return nil
	}

	binary, err := elf.NewFile(file)
	if err != nil {
		return err
	}
	for _, segment := range binary.Progs {
		if segment.Type != elf.PT_INTERP {
			continue
		}
		header, err := io.ReadAll(io.LimitReader(segment.Open(), 4096))
		if err != nil {
			return err
		}
		printReference("interpreter", strings.TrimRight(string(header), "\x00"))
	}
	tags := []struct {
		tag  elf.DynTag
		kind string
	}{
		{elf.DT_NEEDED, "needed"},
		{elf.DT_RUNPATH, "runpath"},
		{elf.DT_RPATH, "rpath"},
	}
	for _, reference := range tags {
		values, err := binary.DynString(reference.tag)
		if err != nil {
			return err
		}
		for _, value := range values {
			printReference(reference.kind, value)
		}
	}
	return nil
}
