// Package v1 is the contract of Darban's machine interface, version 1 (G8a, #147): the frame of a request and of a
// response, the request and result types of every verb, the table of error codes, and one example of each verb in
// examples/. It holds no handler: the interface that answers with these types is darban-core api (G8b, G8c).
//
// A program that imports this package pins a commit until v2.0.0. The stability rule is in README.md.
//
// Every document is read with Decode: a key the type does not have, a key twice, or two keys that differ only in
// letter case are refused before anything is decoded (H2).
package v1

//go:generate go run ./examples/gen_examples.go
