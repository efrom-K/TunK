package app.tunk.mobile;
import java.net.URI;
import java.net.URLDecoder;
import java.util.*;
import org.json.*;

final class Profile {
 final String id,host,sni; final int port;
 Profile(String id,String host,int port,String sni){this.id=id;this.host=host;this.port=port;this.sni=sni;}
 static Profile parse(String input)throws Exception{
  if(input==null||input.length()>8192)throw new IllegalArgumentException();
  URI u=new URI(input.trim());String h=u.getHost(), id=u.getRawUserInfo();
  if(!"vless".equalsIgnoreCase(u.getScheme())||h==null||id==null||!id.matches("(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")||u.getRawQuery()==null||!(u.getRawPath()==null||u.getRawPath().isEmpty()||u.getRawPath().equals("/")))throw new IllegalArgumentException();
  Map<String,String> p=new HashMap<>();
  for(String kv:u.getRawQuery().split("&",-1)){int i=kv.indexOf('=');if(i<=0)throw new IllegalArgumentException();String k=URLDecoder.decode(kv.substring(0,i),"UTF-8"),v=URLDecoder.decode(kv.substring(i+1),"UTF-8");if(p.put(k,v)!=null||!Arrays.asList("security","type","encryption","sni","flow","headerType").contains(k))throw new IllegalArgumentException();}
  if(!"tls".equals(p.get("security"))||!Arrays.asList("tcp","raw").contains(p.getOrDefault("type","tcp"))||!"none".equals(p.getOrDefault("encryption","none"))||!p.getOrDefault("flow","").isEmpty()||!"none".equals(p.getOrDefault("headerType","none")))throw new IllegalArgumentException();
  int port=u.getPort()==-1?443:u.getPort();if(port<1||port>65535||u.getRawAuthority().endsWith(":"))throw new IllegalArgumentException();
  if(h.startsWith("[")&&h.endsWith("]"))h=h.substring(1,h.length()-1);
  String s=p.getOrDefault("sni",h);
  if(s.isEmpty()||s.length()>253||!s.matches("[a-zA-Z0-9.:-]+")||s.contains(".."))throw new IllegalArgumentException();
  return new Profile(id,h,port,s);
 }
 static JSONObject o(Object... args)throws JSONException{JSONObject j=new JSONObject();for(int i=0;i<args.length;i+=2)j.put((String)args[i],args[i+1]);return j;}
 static JSONArray a(Object obj){return new JSONArray().put(obj);}
 JSONObject config(int local,String pass)throws JSONException{
  return o("log",o("loglevel","none"),"inbounds",a(o("listen","127.0.0.1","port",local,"protocol","socks","settings",o("auth","password","accounts",a(o("user","tunk","pass",pass)),"udp",false))),
    "outbounds",a(o("protocol","vless","settings",o("vnext",a(o("address",host,"port",port,"users",a(o("id",id,"encryption","none"))))),"streamSettings",o("network","tcp","security","tls","tlsSettings",o("serverName",sni)))));
 }
}
