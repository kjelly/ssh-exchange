package main

import(
 "crypto/ed25519"
 "crypto/rand"
 "encoding/pem"
 "errors"
 "io"
 "net"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"
 "github.com/kjelly/ssh-exchange/internal/core"
 "golang.org/x/crypto/ssh"
)
// testSigner writes a key pair to dir in the layout scripts/dev-init.sh produces.
func testSigner(t *testing.T,dir,name string)ssh.Signer{
 t.Helper()
 _,k,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 s,e:=ssh.NewSignerFromKey(k);if e!=nil{t.Fatal(e)}
 b,e:=ssh.MarshalPrivateKey(k,"");if e!=nil{t.Fatal(e)}
 if e=os.WriteFile(filepath.Join(dir,name),pem.EncodeToMemory(b),0600);e!=nil{t.Fatal(e)}
 if e=os.WriteFile(filepath.Join(dir,name+".pub"),ssh.MarshalAuthorizedKey(s.PublicKey()),0600);e!=nil{t.Fatal(e)}
 return s
}
func TestSSHExchange(t *testing.T){
 dir:=t.TempDir()
 host,alice,bob:=testSigner(t,dir,"host"),testSigner(t,dir,"alice"),testSigner(t,dir,"bob")
 cfg,users,e:=configuration(dir);if e!=nil{t.Fatal(e)}
 s:=core.New(func(name string)(uint32,error){u,ok:=users[name];if !ok{return 0,io.ErrUnexpectedEOF};return u.uid,nil})
 l,e:=net.Listen("tcp","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer l.Close()
 go func(){for{c,e:=l.Accept();if e!=nil{return};go connection(c,cfg,users,s)}}()
 dial:=func(name string,k ssh.Signer)(*ssh.Client,error){return ssh.Dial("tcp",l.Addr().String(),&ssh.ClientConfig{User:name,Auth:[]ssh.AuthMethod{ssh.PublicKeys(k)},HostKeyCallback:ssh.FixedHostKey(host.PublicKey()),Timeout:3*time.Second})}
 if c,e:=dial("bob",alice);e==nil{c.Close();t.Fatal("wrong key authenticated")}
 run:=func(name string,k ssh.Signer,cmd,input string)(string,error){c,e:=dial(name,k);if e!=nil{return "",e};defer c.Close();ss,e:=c.NewSession();if e!=nil{return "",e};defer ss.Close();ss.Stdin=strings.NewReader(input);out,e:=ss.Output(cmd);return string(out),e}
 id,e:=run("alice",alice,"send bob 1m","hello");if e!=nil{t.Fatal(e)};id=strings.TrimSpace(id)
 if _,e=run("alice",alice,"read "+id,"");e==nil{t.Fatal("unauthorized read")}
 out,e:=run("bob",bob,"read "+id,"");if e!=nil||out!="hello"{t.Fatalf("read: %q %v",out,e)}
 if _,e=run("bob",bob,"read "+id,"");e==nil{t.Fatal("read twice")}
 var exit *ssh.ExitError
 if _,e=run("alice",alice,"id","");!errors.As(e,&exit)||exit.ExitStatus()!=1{t.Fatalf("arbitrary command: %v",e)}
 // The server must leave disconnecting to the client, and still allow one session only.
 c,e:=dial("bob",bob);if e!=nil{t.Fatal(e)};defer c.Close()
 ss,e:=c.NewSession();if e!=nil{t.Fatal(e)}
 if _,e=ss.Output("inbox");e!=nil{t.Fatal(e)}
 var rejected *ssh.OpenChannelError
 if _,e=c.NewSession();!errors.As(e,&rejected)||rejected.Reason!=ssh.Prohibited{t.Fatalf("second session: %v",e)}
}
