package main

import (
 "encoding/binary"
 "encoding/json"
 "net"
 "testing"
)

func TestIPCFramingAndValidation(t *testing.T) {
 a,b:=net.Pipe();defer a.Close();defer b.Close();left,right:=&wire{Conn:a},&wire{Conn:b}
 done:=make(chan error,1);go func(){done<-left.status("helper_ready","")}()
 kind,data,err:=right.read();if err!=nil || kind!=1{t.Fatalf("IPC: %d %v",kind,err)}
 var message map[string]string;if json.Unmarshal(data,&message)!=nil || message["stage"]!="helper_ready"{t.Fatal("status corrupted")}
 if err=<-done;err!=nil{t.Fatal(err)}
 go func(){var n [4]byte;binary.BigEndian.PutUint32(n[:],1<<25);a.Write(n[:])}()
 if _,_,err=right.read();err==nil{t.Fatal("unbounded frame accepted")}
 for _,raw:=range []string{`{"action":"prepare","program":"cmd.exe"}`,`{"action":"stop"} {"action":"recover"}`} {
  if decode([]byte(raw),new(command))==nil{t.Fatal("untrusted control accepted")}
 }
}
func TestOfferAndPacketIsolation(t *testing.T) {
 o:=&offer{Version:1,IPv4:"10.203.0.2",IPv6:"fd42:6d79:6f77::2",DNS:[]string{"1.1.1.1"},MTU:1280}
 if o.validate()!=nil{t.Fatal("valid offer rejected")}
 p:=make([]byte,24);p[0]=0x45;binary.BigEndian.PutUint16(p[2:],24);copy(p[12:],[]byte{8,8,8,8});copy(p[16:],[]byte{10,203,0,2})
 if !validPacket(p,o,false) || validPacket(p,o,true){t.Fatal("packet direction isolation")}
 p[19]=3;if validPacket(p,o,false){t.Fatal("another peer's packet accepted")}
 o.DNS=[]string{"169.254.169.254"};if o.validate()==nil{t.Fatal("link-local DNS accepted")}
}
