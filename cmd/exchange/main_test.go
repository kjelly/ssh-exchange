package main

import (
 "bytes"
 "crypto/ed25519"
 "crypto/rand"
 "crypto/rsa"
 "testing"
 "filippo.io/age"
 "filippo.io/age/agessh"
 "golang.org/x/crypto/ssh"
)

func TestRoundTrip(t *testing.T){
 for _,kind:=range []string{"ed25519","rsa"}{
  t.Run(kind,func(t *testing.T){
   var pub any
   var identity age.Identity
   var err error
   if kind=="rsa"{
    key,e:=rsa.GenerateKey(rand.Reader,2048);if e!=nil{t.Fatal(e)}
    pub=&key.PublicKey;identity,err=agessh.NewRSAIdentity(key)
   }else{
    p,k,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
    pub=p;identity,err=agessh.NewEd25519Identity(k)
   }
   if err!=nil{t.Fatal(err)}
   key,e:=ssh.NewPublicKey(pub);if e!=nil{t.Fatal(e)}
   raw:=ssh.MarshalAuthorizedKey(key)
   if _,e=selectRecipient(raw,"SHA256:wrong");e==nil{t.Fatal("accepted untrusted key")}
   r,e:=selectRecipient(raw,ssh.FingerprintSHA256(key));if e!=nil{t.Fatal(e)}
   plain:=[]byte("test secret")
   cipher,e:=encrypt(plain,r);if e!=nil{t.Fatal(e)}
   if bytes.Contains(cipher,plain){t.Fatal("plaintext leaked")}
   got,e:=decrypt(cipher,identity);if e!=nil||!bytes.Equal(got,plain){t.Fatalf("round trip failed: %v",e)}
   _,wrong,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
   other,e:=agessh.NewEd25519Identity(wrong);if e!=nil{t.Fatal(e)}
   if _,e=decrypt(cipher,other);e==nil{t.Fatal("wrong key decrypted")}
   cipher[len(cipher)-1]^=1
   if _,e=decrypt(cipher,identity);e==nil{t.Fatal("tampering accepted")}
   if _,e=encrypt(make([]byte,maxPayload),r);e==nil{t.Fatal("oversize ciphertext accepted")}
  })
 }
}
