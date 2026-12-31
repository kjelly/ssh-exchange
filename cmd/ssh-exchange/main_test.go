package main

import (
 "os/user"
 "strconv"
 "sync"
 "sync/atomic"
 "testing"
 "time"
)
func TestConsume(t *testing.T){
 u,e:=user.Current();if e!=nil{t.Fatal(e)}
 n,e:=strconv.ParseUint(u.Uid,10,32);if e!=nil{t.Fatal(e)}
 if n==0 {t.Skip("requires non-root account")}
 uid:=uint32(n)
 s:=&store{items:map[string]message{}}
 r:=s.handle(uid,request{Op:"send",To:u.Username,Data:[]byte("secret"),TTL:time.Minute})
 if r.Error!=""{t.Fatal(r.Error)}
 if x:=s.handle(uid+1,request{Op:"read",ID:r.ID});x.Error==""{t.Fatal("unauthorized read")}
 if x:=s.handle(uid,request{Op:"inbox"});len(x.Messages)!=1||x.Messages[0].Data!=nil{t.Fatal("metadata leak")}
 var count atomic.Int32
 var wg sync.WaitGroup
 for i:=0;i<20;i++{wg.Add(1);go func(){defer wg.Done();x:=s.handle(uid,request{Op:"read",ID:r.ID});if x.Error==""{if string(x.Data)!="secret"{t.Error("bad payload")};count.Add(1)}}()}
 wg.Wait()
 if count.Load()!=1{t.Fatal("not atomic",count.Load())}
}
func TestExpiryAndRevoke(t *testing.T){
 s:=&store{items:map[string]message{"old":{ID:"old",From:1,To:2,Expires:time.Now().Add(-time.Second)},"new":{ID:"new",From:1,To:2,Expires:time.Now().Add(time.Minute)}}}
 if x:=s.handle(2,request{Op:"read",ID:"old"});x.Error==""{t.Fatal("expired")}
 if x:=s.handle(2,request{Op:"revoke",ID:"new"});x.Error==""{t.Fatal("unauthorized revoke")}
 if x:=s.handle(1,request{Op:"revoke",ID:"new"});x.Error!=""{t.Fatal(x.Error)}
}
