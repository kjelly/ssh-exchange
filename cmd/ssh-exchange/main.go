//go:build linux

package main

import (
 "bytes"
 "crypto/rand"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "log"
 "net"
 "os"
 "os/user"
 "strconv"
 "strings"
 "sync"
 "syscall"
 "time"
)

const socket = "/run/ssh-exchange/exchange.sock"
const maxPayload = 65536
const maxWire = 2 * maxPayload
const maxMessages = 1024
const maxPerUser = 32

type request struct {
 Op, To, ID string
 Data []byte
 TTL time.Duration
}
type message struct {
 ID string
 From, To uint32
 Expires time.Time
 Data []byte
}
type response struct {
 Error string
 ID string
 Messages []message
 Data []byte
}
type store struct {
 mu sync.Mutex
 items map[string]message
}

func (s *store) expire(now time.Time) {
 for id, m := range s.items {
  if !now.Before(m.Expires) {
   clear(m.Data)
   delete(s.items,id)
  }
 }
}
func failure(s string) response { return response{Error:s} }

func (s *store) handle(uid uint32, r request) response {
 var recipient uint32
 if r.Op == "send" {
  if len(r.Data)==0 || len(r.Data)>maxPayload || r.TTL<=0 || r.TTL>time.Hour { return failure("invalid payload or TTL") }
  u, err := user.Lookup(r.To)
  if err != nil { return failure("unknown recipient") }
  n, err := strconv.ParseUint(u.Uid,10,32)
  if err != nil || n == 0 { return failure("invalid recipient") }
  recipient = uint32(n)
 }
 s.mu.Lock()
 defer s.mu.Unlock()
 now := time.Now()
 s.expire(now)
 switch r.Op {
 case "send":
  outgoing, incoming := 0,0
  for _, m := range s.items {
   if m.From==uid { outgoing++ }
   if m.To==recipient { incoming++ }
  }
  if len(s.items)>=maxMessages || outgoing>=maxPerUser || incoming>=maxPerUser { return failure("quota exceeded") }
  var b [16]byte
  if _,err:=rand.Read(b[:]);err!=nil { return failure("random source unavailable") }
  id:=hex.EncodeToString(b[:])
  s.items[id]=message{ID:id,From:uid,To:recipient,Expires:now.Add(r.TTL),Data:bytes.Clone(r.Data)}
  return response{ID:id}
 case "inbox","sent":
  result:=response{Messages:[]message{}}
  for _,m:=range s.items {
   if (r.Op=="inbox" && m.To==uid)||(r.Op=="sent" && m.From==uid) { m.Data=nil; result.Messages=append(result.Messages,m) }
  }
  return result
 case "read","revoke":
  m,ok:=s.items[r.ID]
  if !ok || (r.Op=="read" && m.To!=uid) || (r.Op=="revoke" && m.From!=uid) { return failure("message not found") }
  delete(s.items,r.ID)
  if r.Op=="revoke" { clear(m.Data); return response{} }
  return response{Data:m.Data}
 default:
  return failure("unknown operation")
 }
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
func serve(c *net.UnixConn,s *store) {
 defer c.Close()
 c.SetDeadline(time.Now().Add(15*time.Second))
 uid,err:=peer(c)
 if err!=nil { return }
 var r request
 if err=json.NewDecoder(io.LimitReader(c,maxWire)).Decode(&r);err!=nil { return }
 defer clear(r.Data)
 result:=s.handle(uid,r)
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
 s:=&store{items:make(map[string]message)}
 go func(){ t:=time.NewTicker(time.Second);defer t.Stop();for now:=range t.C {s.mu.Lock();s.expire(now);s.mu.Unlock()} }()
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
 if len(args)==0 {return errors.New("usage: send USER [TTL] | inbox | sent | read ID | revoke ID")}
 r:=request{Op:args[0],TTL:10*time.Minute}
 switch r.Op {
 case "send":
  if len(args)<2 || len(args)>3 {return errors.New("usage: send USER [TTL]")}
  r.To=args[1]
  if len(args)==3 {d,e:=time.ParseDuration(args[2]);if e!=nil{return e};r.TTL=d}
  data,e:=io.ReadAll(io.LimitReader(os.Stdin,maxPayload+1));if e!=nil{return e};r.Data=data;defer clear(data)
  if len(data)>maxPayload{return errors.New("payload too large")}
 case "read","revoke":
  if len(args)!=2{return errors.New("message ID required")};r.ID=args[1]
 case "inbox","sent":
  if len(args)!=1{return errors.New("unexpected arguments")}
 default:return errors.New("unknown operation")
 }
 c,err:=net.DialTimeout("unix",socket,5*time.Second)
 if err!=nil{return err};defer c.Close()
 c.SetDeadline(time.Now().Add(15*time.Second))
 if err=json.NewEncoder(c).Encode(r);err!=nil{return err}
 var res response
 if err=json.NewDecoder(io.LimitReader(c,4*maxWire)).Decode(&res);err!=nil{return err}
 if res.Error!="" {return errors.New(res.Error)}
 defer clear(res.Data)
 switch r.Op {
 case "read":_,err=os.Stdout.Write(res.Data)
 case "send":_,err=fmt.Fprintln(os.Stdout,res.ID)
 case "inbox","sent":err=json.NewEncoder(os.Stdout).Encode(res.Messages)
 }
 return err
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
