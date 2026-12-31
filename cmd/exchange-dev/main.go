// Development only: never deploy this binary to production.
package main

import(
 "bytes"
 "encoding/binary"
 "errors"
 "flag"
 "fmt"
 "io"
 "log"
 "net"
 "os"
 "path/filepath"
 "strings"
 "time"

 "github.com/kjelly/ssh-exchange/internal/core"
 "golang.org/x/crypto/ssh"
)
type account struct{uid uint32;key ssh.PublicKey}
func configuration(dir string)(*ssh.ServerConfig,map[string]account,error){
 users:=map[string]account{}
 for i,name:=range []string{"alice","bob"}{
  raw,e:=os.ReadFile(filepath.Join(dir,name+".pub"));if e!=nil{return nil,nil,e}
  key,_,_,rest,e:=ssh.ParseAuthorizedKey(raw);if e!=nil||len(bytes.TrimSpace(rest))!=0{return nil,nil,errors.New("invalid user public key")}
  users[name]=account{uint32(i+1001),key}
 }
 cfg:=&ssh.ServerConfig{MaxAuthTries:3,PublicKeyCallback:func(c ssh.ConnMetadata,k ssh.PublicKey)(*ssh.Permissions,error){
  u,ok:=users[c.User()];if !ok||!bytes.Equal(u.key.Marshal(),k.Marshal()){return nil,errors.New("authentication failed")};return nil,nil
 }}
 raw,e:=os.ReadFile(filepath.Join(dir,"host"));if e!=nil{return nil,nil,e}
 signer,e:=ssh.ParsePrivateKey(raw);if e!=nil{return nil,nil,e};cfg.AddHostKey(signer)
 return cfg,users,nil
}
func session(ch ssh.Channel,reqs <-chan *ssh.Request,uid uint32,s *core.Store){
 defer ch.Close()
 for req:=range reqs{
  if req.Type!="exec"{if req.WantReply{_ = req.Reply(false,nil)};continue}
  var p struct{Command string}
  if ssh.Unmarshal(req.Payload,&p)!=nil||len(p.Command)>1024{_ = req.Reply(false,nil);return}
  if req.WantReply{if req.Reply(true,nil)!=nil{return}}
  // No shell, PTY, subsystem or arbitrary process execution.
  r,e:=core.Parse(strings.Fields(p.Command),ch)
  defer clear(r.Data)
  if e==nil{res:=s.Handle(uid,r);defer clear(res.Data);e=core.Write(ch,r.Op,res)}
  status:=uint32(0)
  if e!=nil{status=1;fmt.Fprintln(ch.Stderr(),e)}
  payload:=make([]byte,4);binary.BigEndian.PutUint32(payload,status)
  _,_=ch.SendRequest("exit-status",false,payload)
  return
 }
}
func connection(raw net.Conn,cfg *ssh.ServerConfig,users map[string]account,s *core.Store){
 defer raw.Close()
 _=raw.SetDeadline(time.Now().Add(30*time.Second))
 conn,chans,reqs,e:=ssh.NewServerConn(raw,cfg);if e!=nil{return};defer conn.Close()
 go ssh.DiscardRequests(reqs)
 uid:=users[conn.User()].uid
 // One session per connection; reject forwarding channels. After the session,
 // let the client disconnect first (bounded by the deadline above): closing the
 // socket early makes OpenSSH report failure (255) for successful commands.
 accepted:=false
 for incoming:=range chans{
  if incoming.ChannelType()!="session"||accepted{_ = incoming.Reject(ssh.Prohibited,"session only");continue}
  ch,requests,e:=incoming.Accept();if e!=nil{return};accepted=true
  session(ch,requests,uid,s)
  go ssh.DiscardRequests(requests)
 }
}
func run()error{
 dir:=flag.String("keys",".dev","test key directory")
 port:=flag.Int("port",2222,"loopback port")
 flag.Parse()
 if *port<1||*port>65535{return errors.New("invalid port")}
 cfg,users,e:=configuration(*dir);if e!=nil{return e}
 s:=core.New(func(name string)(uint32,error){u,ok:=users[name];if !ok{return 0,errors.New("unknown user")};return u.uid,nil})
 l,e:=net.Listen("tcp",fmt.Sprintf("127.0.0.1:%d",*port));if e!=nil{return e};defer l.Close()
 done:=make(chan struct{});defer close(done)
 go func(){t:=time.NewTicker(time.Second);defer t.Stop();for{select{case now:=<-t.C:s.Sweep(now);case <-done:return}}}()
 log.Printf("DEVELOPMENT ONLY: listening on %s",l.Addr())
 slots:=make(chan struct{},32)
 for{c,e:=l.Accept();if e!=nil{return e};select{case slots<-struct{}{}:go func(){defer func(){<-slots}();connection(c,cfg,users,s)}();default:c.Close()}}
}
func main(){if e:=run();e!=nil&&!errors.Is(e,io.EOF){log.Fatal(e)}}
