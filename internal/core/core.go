package core

import("bytes";"crypto/rand";"encoding/hex";"sync";"time";"errors";"io";"fmt";"encoding/json")

const MaxPayload = 65536
const maxMessages = 1024
const maxPerUser = 32

type Request struct {
 Op, To, ID string
 Data []byte
 TTL time.Duration
}
type Message struct {
 ID string
 From, To uint32
 Expires time.Time
 Data []byte
}
type Response struct {
 Error string
 ID string
 Messages []Message
 Data []byte
}
type Store struct {
 lookup func(string)(uint32,error)
 mu sync.Mutex
 items map[string]Message
}

func (s *Store) expire(now time.Time) {
 for id, m := range s.items {
  if !now.Before(m.Expires) {
   clear(m.Data)
   delete(s.items,id)
  }
 }
}
func failure(s string) Response { return Response{Error:s} }

func (s *Store) Handle(uid uint32, r Request) Response {
 var recipient uint32
 if r.Op == "send" {
  if len(r.Data)==0 || len(r.Data)>MaxPayload || r.TTL<=0 || r.TTL>time.Hour { return failure("invalid payload or TTL") }
  n, err := s.lookup(r.To)
  if err != nil || n == 0 { return failure("unknown recipient") }
  recipient = n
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
  s.items[id]=Message{ID:id,From:uid,To:recipient,Expires:now.Add(r.TTL),Data:bytes.Clone(r.Data)}
  return Response{ID:id}
 case "inbox","sent":
  result:=Response{Messages:[]Message{}}
  for _,m:=range s.items {
   if (r.Op=="inbox" && m.To==uid)||(r.Op=="sent" && m.From==uid) { m.Data=nil; result.Messages=append(result.Messages,m) }
  }
  return result
 case "read","revoke":
  m,ok:=s.items[r.ID]
  if !ok || (r.Op=="read" && m.To!=uid) || (r.Op=="revoke" && m.From!=uid) { return failure("Message not found") }
  delete(s.items,r.ID)
  if r.Op=="revoke" { clear(m.Data); return Response{} }
  return Response{Data:m.Data}
 default:
  return failure("unknown operation")
 }
}


func New(lookup func(string)(uint32,error))*Store{return &Store{lookup:lookup,items:make(map[string]Message)}}
func(s *Store) Sweep(now time.Time){s.mu.Lock();defer s.mu.Unlock();s.expire(now)}
func Parse(args []string,input io.Reader)(Request,error){
 if len(args)==0{return Request{},errors.New("usage: send USER [TTL] | inbox | sent | read ID | revoke ID")}
 r:=Request{Op:args[0],TTL:10*time.Minute}
 switch r.Op{
 case "send":
  if len(args)<2||len(args)>3{return r,errors.New("usage: send USER [TTL]")}
  r.To=args[1]
  if len(args)==3{d,e:=time.ParseDuration(args[2]);if e!=nil{return r,e};r.TTL=d}
  data,e:=io.ReadAll(io.LimitReader(input,MaxPayload+1));if e!=nil{return r,e}
  if len(data)>MaxPayload{clear(data);return r,errors.New("payload too large")};r.Data=data
 case "read","revoke":
  if len(args)!=2{return r,errors.New("message ID required")};r.ID=args[1]
 case "inbox","sent":
  if len(args)!=1{return r,errors.New("unexpected arguments")}
 default:return r,errors.New("unknown operation")
 };return r,nil
}
func Write(w io.Writer,op string,res Response)error{
 if res.Error!=""{return errors.New(res.Error)}
 switch op{
 case "read":_,e:=w.Write(res.Data);return e
 case "send":_,e:=fmt.Fprintln(w,res.ID);return e
 case "inbox","sent":return json.NewEncoder(w).Encode(res.Messages)
 };return nil
}
