//go:build linux

package main

import (



 "encoding/json"

 "fmt"
 "io"
 "github.com/kjelly/ssh-exchange/internal/core"
 "log"
 "net"
 "os"
 "os/user"
 "strconv"
 "strings"

 "syscall"
 "time"
)

const socket = "/run/ssh-exchange/exchange.sock"
const maxWire = 2 * core.MaxPayload
func lookup(name string)(uint32,error){
 u,e:=user.Lookup(name);if e!=nil{return 0,e}
 n,e:=strconv.ParseUint(u.Uid,10,32);return uint32(n),e
}
func peer(c *net.UnixConn) (uint32,error) {
 raw,err:=c.SyscallConn()
 if err!=nil { return 0,err }
 var cred *syscall.Ucred
 var inner error
 err=raw.Control(func(fd uintptr){ cred,inner=syscall.GetsockoptUcred(int(fd),syscall.SOL_SOCKET,syscall.SO_PEERCRED) })
 if err!=nil {return 0,err}
 if inner!=nil {return 0,inner}
 return cred.Uid,nil
}
func serve(c *net.UnixConn,s *core.Store) {
 defer c.Close()
 c.SetDeadline(time.Now().Add(15*time.Second))
 uid,err:=peer(c)
 if err!=nil { return }
 var r core.Request
 if err=json.NewDecoder(io.LimitReader(c,maxWire)).Decode(&r);err!=nil { return }
 defer clear(r.Data)
 result:=s.Handle(uid,r)
 defer clear(result.Data)
 if err=json.NewEncoder(c).Encode(result);err!=nil { log.Printf("response delivery failed uid=%d",uid) }
 log.Printf("uid=%d operation=%q success=%t",uid,auditOp(r.Op),result.Error=="")
}
func auditOp(op string) string {
 switch op {case "send","read","revoke","inbox","sent":return op};return "invalid"
}
func daemon() error {
 l,err:=net.ListenUnix("unix",&net.UnixAddr{Name:socket,Net:"unix"})
 if err!=nil{return err}
 defer l.Close()
 if err=os.Chmod(socket,0660);err!=nil{return err}
 s:=core.New(lookup)
 go func(){ t:=time.NewTicker(time.Second);defer t.Stop();for now:=range t.C {s.Sweep(now)} }()
 slots:=make(chan struct{},32)
 for {
  c,err:=l.AcceptUnix()
  if err!=nil{return err}
  select {
  case slots<-struct{}{}:go func(){defer func(){<-slots}();serve(c,s)}()
  default:c.Close()
  }
 }
}
func client(args []string) error {
 r,err:=core.Parse(args,os.Stdin);if err!=nil{return err};defer clear(r.Data)
 c,err:=net.DialTimeout("unix",socket,5*time.Second)
 if err!=nil{return err};defer c.Close()
 c.SetDeadline(time.Now().Add(15*time.Second))
 if err=json.NewEncoder(c).Encode(r);err!=nil{return err}
 var res core.Response
 if err=json.NewDecoder(io.LimitReader(c,4*maxWire)).Decode(&res);err!=nil{return err}
 defer clear(res.Data)
 return core.Write(os.Stdout,r.Op,res)
}
func main(){
 args:=os.Args[1:]
 var err error
 if len(args)==1 && args[0]=="daemon" {err=daemon()} else {
  if original,ok:=os.LookupEnv("SSH_ORIGINAL_COMMAND");ok {args=strings.Fields(original)}
  err=client(args)
 }
 if err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}
}
