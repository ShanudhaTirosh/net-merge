package xray

import "fmt"

func sprint(v any) string { return fmt.Sprintf("%v %+v", v, v) }
