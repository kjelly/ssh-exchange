package main

import (
 "bytes"
 "context"
 "errors"
 "flag"
 "fmt"
 "io"
 "net/http"
 "os"
 "os/exec"
 "regexp"
 "strings"
 "time"

 "filippo.io/age"
 "filippo.io/age/agessh"
 "golang.org/x/crypto/ssh"
 "golang.org/x/term"
)

const maxPayload = 65536
const maxKeys = 256 * 1024
var username = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.@-]{0,127}$`)
var githubUser = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,38}$`)
var messageID = regexp.MustCompile(`^[a-f0-9]{32}$`)

func bounded(r io.Reader, n int64) ([]byte,error) {
 b,e:=io.ReadAll(io.LimitReader(r,n+1))
 if e!=nil{return nil,e}
 if int64(len(b))>n{return nil,errors.New("input exceeds size limit")}
 return b,nil
}

// Only an explicitly trusted fingerprint is selected, never all login keys.
func selectRecipient(data []byte, fingerprint string)(age.Recipient,error){
 if !strings.HasPrefix(fingerprint,"SHA256:"){return nil,errors.New("trusted SHA256 fingerprint required")}
 for _,line:=range bytes.Split(data,[]byte("\n")){
  line=bytes.TrimSpace(line)
  if len(line)==0||line[0]=='#'{continue}
  key,_,_,_,err:=ssh.ParseAuthorizedKey(line)
  if err!=nil{continue}
  if ssh.FingerprintSHA256(key)!=fingerprint{continue}
  return agessh.ParseRecipient(string(ssh.MarshalAuthorizedKey(key)))
 }
 return nil,errors.New("trusted recipient key not found")
}

func loadKeys(ctx context.Context, provider, source, recipient string)([]byte,error){
 switch provider{
 case "file","authorized_keys":
  if source==""{return nil,errors.New("-source must specify the local public key file")}
  f,e:=os.Open(source);if e!=nil{return nil,e};defer f.Close()
  return bounded(f,maxKeys)
 case "github":
  if !githubUser.MatchString(source){return nil,errors.New("-source must specify the mapped GitHub username")}
  req,e:=http.NewRequestWithContext(ctx,http.MethodGet,"https://github.com/"+source+".keys",nil);if e!=nil{return nil,e}
  h:=&http.Client{Timeout:10*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return errors.New("redirect rejected")}}
  res,e:=h.Do(req);if e!=nil{return nil,e};defer res.Body.Close()
  if res.StatusCode!=200{return nil,fmt.Errorf("GitHub key lookup: HTTP %d",res.StatusCode)}
  return bounded(res.Body,maxKeys)
 case "sssd":
  if source!=""{return nil,errors.New("sssd does not accept -source")}
  cmd:=exec.CommandContext(ctx,"/usr/bin/sss_ssh_authorizedkeys",recipient)
  return commandOutput(cmd,maxKeys)
 default:return nil,errors.New("unknown provider")
 }
}

func encrypt(data []byte,r age.Recipient)([]byte,error){
 var out bytes.Buffer
 w,e:=age.Encrypt(&out,r);if e!=nil{return nil,e}
 if _,e=w.Write(data);e!=nil{return nil,e}
 if e=w.Close();e!=nil{return nil,e}
 if out.Len()>maxPayload{return nil,errors.New("ciphertext exceeds server 64 KiB limit")}
 return out.Bytes(),nil
}

func decrypt(data []byte,i age.Identity)([]byte,error){
 r,e:=age.Decrypt(bytes.NewReader(data),i);if e!=nil{return nil,e}
 return bounded(r,maxPayload)
}

func loadIdentity(path string)(age.Identity,error){
 f,e:=os.Open(path);if e!=nil{return nil,e};defer f.Close()
 b,e:=bounded(f,maxKeys);if e!=nil{return nil,e}
 // EncryptedSSHIdentity retains the PEM for lazy decryption.
 i,e:=agessh.ParseIdentity(b)
 if e==nil{return i,nil}
 var missing *ssh.PassphraseMissingError
 if !errors.As(e,&missing)||missing.PublicKey==nil{return nil,e}
 return agessh.NewEncryptedSSHIdentity(missing.PublicKey,b,func()([]byte,error){
  tty,e:=os.OpenFile("/dev/tty",os.O_RDWR,0);if e!=nil{return nil,e};defer tty.Close()
  fmt.Fprint(tty,"SSH key passphrase: ")
  p,e:=term.ReadPassword(int(tty.Fd()))
  fmt.Fprintln(tty)
  return p,e
 })
}

func commandOutput(cmd *exec.Cmd, limit int64)([]byte,error){
 cmd.Stderr=os.Stderr
 p,e:=cmd.StdoutPipe();if e!=nil{return nil,e}
 if e=cmd.Start();e!=nil{return nil,e}
 b,e:=bounded(p,limit)
 if e!=nil{_ = cmd.Process.Kill()}
 wait:=cmd.Wait()
 if e!=nil{return nil,e}
 if wait!=nil{return nil,wait}
 return b,nil
}
func sshCommand(ctx context.Context, host string, args ...string)*exec.Cmd{
 a:=[]string{"-T","-o","StrictHostKeyChecking=yes","-o","ForwardAgent=no","-o","ClearAllForwardings=yes","--",host}
 return exec.CommandContext(ctx,"ssh",append(a,args...)...)
}

func run(args []string)error{
 if len(args)==0{return errors.New("usage: exchange send|read|inbox|sent|revoke [flags]")}
 fs:=flag.NewFlagSet(args[0],flag.ContinueOnError)
 host:=fs.String("host","exchange","OpenSSH destination or alias")
 provider:=fs.String("provider","file","file, authorized_keys, github, sssd")
 source:=fs.String("source","","public key file or GitHub username")
 pin:=fs.String("fingerprint","","trusted SHA256 SSH key fingerprint")
 identity:=fs.String("identity","","local SSH private key path")
 ttl:=fs.Duration("ttl",10*time.Minute,"message TTL")
 if e:=fs.Parse(args[1:]);e!=nil{return e}
 if *host==""||strings.HasPrefix(*host,"-")||strings.ContainsAny(*host," \t\r\n"){return errors.New("invalid SSH destination")}
 ctx,cancel:=context.WithTimeout(context.Background(),2*time.Minute);defer cancel()
 switch args[0]{
 case "send":
  if fs.NArg()!=1||!username.MatchString(fs.Arg(0)){return errors.New("send requires recipient username")}
  if *ttl<=0||*ttl>time.Hour{return errors.New("TTL must be positive and at most one hour")}
  keys,e:=loadKeys(ctx,*provider,*source,fs.Arg(0));if e!=nil{return e}
  r,e:=selectRecipient(keys,*pin);if e!=nil{return e}
  data,e:=bounded(os.Stdin,maxPayload);if e!=nil{return e};defer clear(data)
  if len(data)==0{return errors.New("empty payload")}
  cipher,e:=encrypt(data,r);if e!=nil{return e}
  cmd:=sshCommand(ctx,*host,"send",fs.Arg(0),ttl.String())
  cmd.Stdin=bytes.NewReader(cipher);cmd.Stdout=os.Stdout;cmd.Stderr=os.Stderr
  return cmd.Run()
 case "read":
  if fs.NArg()!=1||!messageID.MatchString(fs.Arg(0))||*identity==""{return errors.New("read requires -identity and message ID")}
  i,e:=loadIdentity(*identity);if e!=nil{return e}
  cipher,e:=commandOutput(sshCommand(ctx,*host,"read",fs.Arg(0)),maxPayload);if e!=nil{return e}
  plain,e:=decrypt(cipher,i);if e!=nil{return fmt.Errorf("message consumed; decryption failed: %w",e)}
  defer clear(plain)
  _,e=os.Stdout.Write(plain);return e
 case "inbox","sent","revoke":
  remote:=[]string{args[0]}
  if args[0]=="revoke"{if fs.NArg()!=1||!messageID.MatchString(fs.Arg(0)){return errors.New("message ID required")};remote=append(remote,fs.Arg(0))}else if fs.NArg()!=0{return errors.New("unexpected arguments")}
  cmd:=sshCommand(ctx,*host,remote...);cmd.Stdout=os.Stdout;cmd.Stderr=os.Stderr
  return cmd.Run()
 default:return errors.New("unknown operation")
 }
}
func main(){if e:=run(os.Args[1:]);e!=nil{fmt.Fprintln(os.Stderr,e);os.Exit(1)}}
