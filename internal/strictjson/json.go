// Package strictjson decodes bounded JSON with exact field names and no duplicates.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"unicode/utf8"
)

func ReadFile(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("input must be a regular file")
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("JSON exceeds %d bytes", limit)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("JSON exceeds %d bytes", limit)
	}
	return data, nil
}

func Decode(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return errors.New("JSON must be UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := check(decoder, reflect.TypeOf(dst).Elem(), "$"); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("expected exactly one JSON value")
	}
	if err := json.Unmarshal(data, dst); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			return fmt.Errorf("invalid value at byte %d", typeErr.Offset)
		}
		return errors.New("invalid JSON value")
	}
	return nil
}

func check(decoder *json.Decoder, target reflect.Type, path string) error {
	value, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("%s: malformed JSON near byte %d", path, decoder.InputOffset())
	}
	if target.Kind() == reflect.Pointer {
		target = target.Elem()
	}
	switch target.Kind() {
	case reflect.Struct:
		if value == json.Delim('{') {
			return checkObject(decoder, target, path)
		}
	case reflect.Slice:
		if value == json.Delim('[') {
			for index := 0; decoder.More(); index++ {
				if err := check(decoder, target.Elem(), fmt.Sprintf("%s[%d]", path, index)); err != nil {
					return err
				}
			}
			return closeContainer(decoder, ']', path)
		}
	case reflect.String:
		if _, ok := value.(string); ok {
			return nil
		}
	case reflect.Bool:
		if _, ok := value.(bool); ok {
			return nil
		}
	case reflect.Int, reflect.Int64, reflect.Uint64:
		if _, ok := value.(json.Number); ok {
			return nil
		}
	}
	return fmt.Errorf("%s: expected %s", path, target.Kind())
}

func checkObject(decoder *json.Decoder, target reflect.Type, path string) error {
	fields := make(map[string]reflect.StructField, target.NumField())
	for index := 0; index < target.NumField(); index++ {
		field := target.Field(index)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name != "-" {
			fields[name] = field
		}
	}
	seen := make(map[string]bool, len(fields))
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return fmt.Errorf("%s: invalid object key near byte %d", path, decoder.InputOffset())
		}
		name := key.(string)
		field, ok := fields[name]
		if !ok {
			return fmt.Errorf("%s: unknown field near byte %d", path, decoder.InputOffset())
		}
		if seen[name] {
			return fmt.Errorf("%s.%s: duplicate field", path, name)
		}
		seen[name] = true
		if err := check(decoder, field.Type, path+"."+name); err != nil {
			return err
		}
	}
	if err := closeContainer(decoder, '}', path); err != nil {
		return err
	}
	for index := 0; index < target.NumField(); index++ {
		field := target.Field(index)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if field.Tag.Get("required") == "true" && !seen[name] {
			return fmt.Errorf("%s.%s: missing field", path, name)
		}
	}
	return nil
}

func closeContainer(decoder *json.Decoder, end json.Delim, path string) error {
	value, err := decoder.Token()
	if err != nil || value != end {
		return fmt.Errorf("%s: malformed JSON near byte %d", path, decoder.InputOffset())
	}
	return nil
}
