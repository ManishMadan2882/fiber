// Package utils is a minimal stub of github.com/gofiber/utils/v2 for the
// requestlife analyzer tests.
package utils

import "unsafe"

func UnsafeString(b []byte) string { return unsafe.String(unsafe.SliceData(b), len(b)) }

func Trim(s string, cutset byte) string { return s }
