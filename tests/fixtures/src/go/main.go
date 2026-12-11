// shapes: a small Go program for the tests (see build.sh): methods, an
// interface, a closure.
package main

import "os"

type Shape interface{ Area() int }

type Rect struct{ W, H int }

func (r Rect) Area() int { return r.W * r.H }

//go:noinline
func describe(s Shape) int { return s.Area() + 1 }

func main() {
	total := func(n int) int { return n + len(os.Args) }
	println(describe(Rect{2, 3}), total(4))
}
