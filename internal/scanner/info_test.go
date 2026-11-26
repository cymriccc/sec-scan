package scanner

import "testing"

func TestInfoLeakResult_Fields(t *testing.T) {
leak := InfoLeakResult{
Header: "X-Powered-By",
Value:  "Express",
Found:  true,
}

if !leak.Found || leak.Header != "X-Powered-By" || leak.Value != "Express" {
t.Fatalf("unexpected InfoLeakResult state: %+v", leak)
}
}
