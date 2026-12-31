//go:build linux

package main

import("testing";"os/user";"strconv")
func TestLookup(t *testing.T){u,e:=user.Current();if e!=nil{t.Fatal(e)};n,e:=strconv.ParseUint(u.Uid,10,32);if e!=nil{t.Fatal(e)};got,e:=lookup(u.Username);if e!=nil||got!=uint32(n){t.Fatalf("lookup failed: %v",e)}}
