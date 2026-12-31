package core

import (
 "errors"
 "sync"
 "sync/atomic"
 "testing"
 "time"
)
func TestConsume(t *testing.T){
 uid:=uint32(1001)
 s:=New(func(name string)(uint32,error){if name=="alice"{return uid,nil};return 0,errors.New("unknown")})
 r:=s.Handle(uid,Request{Op:"send",To:"alice",Data:[]byte("secret"),TTL:time.Minute})
 if r.Error!=""{t.Fatal(r.Error)}
 if x:=s.Handle(uid+1,Request{Op:"read",ID:r.ID});x.Error==""{t.Fatal("unauthorized read")}
 if x:=s.Handle(uid,Request{Op:"inbox"});len(x.Messages)!=1||x.Messages[0].Data!=nil{t.Fatal("metadata leak")}
 var count atomic.Int32
 var wg sync.WaitGroup
 for i:=0;i<20;i++{wg.Add(1);go func(){defer wg.Done();x:=s.Handle(uid,Request{Op:"read",ID:r.ID});if x.Error==""{if string(x.Data)!="secret"{t.Error("bad payload")};count.Add(1)}}()}
 wg.Wait()
 if count.Load()!=1{t.Fatal("not atomic",count.Load())}
}
func TestExpiryAndRevoke(t *testing.T){
 s:=&Store{items:map[string]Message{"old":{ID:"old",From:1,To:2,Expires:time.Now().Add(-time.Second)},"new":{ID:"new",From:1,To:2,Expires:time.Now().Add(time.Minute)}}}
 if x:=s.Handle(2,Request{Op:"read",ID:"old"});x.Error==""{t.Fatal("expired")}
 if x:=s.Handle(2,Request{Op:"revoke",ID:"new"});x.Error==""{t.Fatal("unauthorized revoke")}
 if x:=s.Handle(1,Request{Op:"revoke",ID:"new"});x.Error!=""{t.Fatal(x.Error)}
}
