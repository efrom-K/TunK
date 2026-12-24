package app.tunk.mobile;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.json.*;

final class Profile {
 static final String BAD_LINK="Invalid VLESS link.", BAD_CREDENTIAL="A single valid UUID is required.", BAD_ADDRESS="A valid server host and port are required.", BAD_OPTION="Unsupported profile option.", REPEATED="The link contains a repeated option.", BAD_SECURITY="Unsupported security mode. Only standard certificate-verified TLS is supported.", BAD_TLS="Only standard VLESS over TCP with verified TLS is supported.";
 static final class ImportError extends IllegalArgumentException { ImportError(String message){super(message);} }
 final String id,host,sni; final int port; final List<String> alpn;
 Profile(String id,String host,int port,String sni,List<String> alpn){this.id=id;this.host=host;this.port=port;this.sni=sni;this.alpn=Collections.unmodifiableList(new ArrayList<>(alpn));}
 private static boolean hostOk(String s){
  if(s==null||s.isEmpty()||s.length()>253)return false;
  if(s.contains(":")){
   if(!s.matches("[a-fA-F0-9:.]+"))return false;
   try{return new URI("https://["+s+"]/" ).getHost()!=null;}catch(Exception ignored){return false;}
  }
  for(String label:s.split("\\.",-1))if(!label.matches("(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"))return false;
  return true;
 }
 static Profile parse(String input){
  if(input==null)throw new ImportError(BAD_LINK);
  String raw=input.trim();if(raw.isEmpty()||raw.getBytes(StandardCharsets.UTF_8).length>8192||raw.matches("(?s).*[\\s\\p{Cntrl}\\\\].*"))throw new ImportError(BAD_LINK);
  final URI u;try{u=new URI(raw);}catch(Exception ignored){throw new ImportError(BAD_LINK);}
  String h=u.getHost(), id=u.getRawUserInfo();
  if(!"vless".equalsIgnoreCase(u.getScheme())||!(u.getRawPath()==null||u.getRawPath().isEmpty()||u.getRawPath().equals("/")))throw new ImportError(BAD_LINK);
  if(id==null||!id.matches("(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"))throw new ImportError(BAD_CREDENTIAL);
  if(h==null||u.getRawAuthority().endsWith(":"))throw new ImportError(BAD_ADDRESS);
  if(u.getRawQuery()==null||u.getRawQuery().isEmpty())throw new ImportError(BAD_SECURITY);
  Map<String,String> p=new HashMap<>();
  for(String kv:u.getRawQuery().split("&",-1)){
   int i=kv.indexOf('=');if(i<=0)throw new ImportError(BAD_LINK);
   final String k,v;try{k=URLDecoder.decode(kv.substring(0,i),"UTF-8");v=URLDecoder.decode(kv.substring(i+1),"UTF-8");}catch(Exception ignored){throw new ImportError(BAD_LINK);}
   if(p.put(k,v)!=null)throw new ImportError(REPEATED);
  }
  if(!"tls".equals(p.get("security")))throw new ImportError(BAD_SECURITY);
  if(!Arrays.asList("security","type","encryption","sni","flow","headerType","allowInsecure","alpn").containsAll(p.keySet()))throw new ImportError(BAD_OPTION);
  if(!Arrays.asList("tcp","raw").contains(p.getOrDefault("type","tcp"))||!"none".equals(p.getOrDefault("encryption","none"))||!p.getOrDefault("flow","").isEmpty()||!"none".equals(p.getOrDefault("headerType","none"))||!Arrays.asList("0","false").contains(p.getOrDefault("allowInsecure","false")))throw new ImportError(BAD_TLS);
  int port=u.getPort()==-1?443:u.getPort();if(port<1||port>65535)throw new ImportError(BAD_ADDRESS);
  if(h.startsWith("[")&&h.endsWith("]"))h=h.substring(1,h.length()-1);
  String s=p.getOrDefault("sni",h);if(!hostOk(h)||!hostOk(s)||s.equalsIgnoreCase("frommitm"))throw new ImportError(BAD_ADDRESS);
  List<String> alpn=p.containsKey("alpn")?Arrays.asList(p.get("alpn").split(",",-1)):Collections.emptyList();
  if(!Arrays.asList("h2","http/1.1").containsAll(alpn))throw new ImportError(BAD_OPTION);
  return new Profile(id,h,port,s,alpn);
 }
 static JSONObject o(Object... args)throws JSONException{JSONObject j=new JSONObject();for(int i=0;i<args.length;i+=2)j.put((String)args[i],args[i+1]);return j;}
 static JSONArray a(Object obj){return new JSONArray().put(obj);}
 JSONObject config(int local,String pass)throws JSONException{
  JSONObject tls=o("serverName",sni);
  if(!alpn.isEmpty())tls.put("alpn",new JSONArray(alpn));
  JSONObject account=o("user","tunk","pass",pass);
  JSONObject inbound=o("listen","127.0.0.1","port",local,"protocol","socks", "settings",o("auth","password","accounts",a(account),"udp",false));
  JSONObject user=o("id",id,"encryption","none");
  JSONObject endpoint=o("address",host,"port",port,"users",a(user));
  JSONObject outbound=o("protocol","vless","settings",o("vnext",a(endpoint)),"streamSettings",o("network","tcp","security","tls","tlsSettings",tls));
  return o("log",o("loglevel","none"),"inbounds",a(inbound),"outbounds",a(outbound));
 }
}
