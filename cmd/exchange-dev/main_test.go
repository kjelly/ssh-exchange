package main

import(
 "bytes"
 "crypto/ed25519"
 "crypto/rand"
 "io"
 "net"
 "strings"
 "testing"
 "time"
 "github.com/kjelly/ssh-exchange/internal/core"
 "golang.org/x/crypto/ssh"
)
func testSigner(t *testing.T)ssh.Signer{t.Helper();_,k,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)};s,e:=ssh.NewSignerFromKey(k);if e!=nil{t.Fatal(e)};return s}
func TestSSHExchange(t *testing.T){
 host,alice,bob:=testSigner(t),testSigner(t),testSigner(t)
 users:=map[string]account{"alice":{1001,alice.PublicKey()},"bob":{1002,bob.PublicKey()}}
 cfg:=&ssh.ServerConfig{PublicKeyCallback:func(c ssh.ConnMetadata,k ssh.PublicKey)(*ssh.Permissions,error){u,ok:=users[c.User()];if !ok||!bytes.Equal(u.key.Marshal(),k.Marshal()){return nil,io.ErrUnexpectedEOF};return nil,nil}}
 cfg.AddHostKey(host)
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
 if _,e=run("alice",alice,"id","");e==nil{t.Fatal("arbitrary command accepted")}
}
