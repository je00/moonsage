package daemon

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
)

func configWarnings(raw []byte, schema reflect.Type, prefix string) []string {
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) != nil {
		return nil // LoadConfig 已核过已知键的类型
	}
	known := make(map[string]reflect.Type, schema.NumField())
	for i := 0; i < schema.NumField(); i++ {
		field := schema.Field(i)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name != "-" {
			known[name] = field.Type
		}
	}
	names := slices.Sorted(maps.Keys(known))
	var warnings []string
	for _, name := range slices.Sorted(maps.Keys(keys)) {
		index := slices.IndexFunc(names, func(k string) bool { return strings.EqualFold(name, k) })
		if index >= 0 {
			field := known[names[index]]
			if field.Kind() == reflect.Pointer && field.Elem().Kind() == reflect.Struct {
				warnings = append(warnings, configWarnings(keys[name], field.Elem(), prefix+names[index]+".")...)
			}
			continue
		}
		msg := fmt.Sprintf("moonsaged.json 忽略未知键 %q", prefix+name)
		if want := configTypo(strings.ToLower(name), names); want != "" {
			msg += fmt.Sprintf("，像是 %q 写错了，这一项现在按默认值走", prefix+want)
		}
		warnings = append(warnings, msg)
	}
	return warnings
}

func configTypo(name string, known []string) string {
	normalized := strings.ReplaceAll(name, "-", "_")
	if slices.Contains(known, normalized) {
		return normalized
	}
	var match string
	for _, candidate := range known {
		if oneEdit([]rune(name), []rune(candidate)) {
			if match != "" {
				return "" // 有多个可能，报告未知键即可
			}
			match = candidate
		}
	}
	return match
}

func oneEdit(a, b []rune) bool {
	if len(a) > len(b) {
		a, b = b, a
	}
	diff := len(b) - len(a)
	if diff > 1 {
		return false
	}
	for i, c := range a {
		if c == b[i] {
			continue
		}
		return slices.Equal(a[i+1-diff:], b[i+1:])
	}
	return diff == 1
}
