package app.tunk.mobile;
import android.app.*;
import android.content.*;
import android.os.Bundle;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.json.*;
public final class Checks extends Instrumentation {
 static final String UUID="00000000-0000-4000-8000-000000000001";
 static void check(boolean v,String msg)throws Exception{if(!v)throw new Exception(msg);}
 public void onCreate(Bundle b){super.onCreate(b);start();}
 int free()throws Exception{try(ServerSocket s=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))){return s.getLocalPort();}}
 File asset(String name)throws Exception{File dest=new File(getTargetContext().getCacheDir(),name);try(InputStream src=getContext().getAssets().open(name);OutputStream out=new FileOutputStream(dest)){byte[] b=new byte[4096];int n;while((n=src.read(b))!=-1)out.write(b,0,n);}return dest;}
 String bin(){return new File(getTargetContext().getApplicationInfo().nativeLibraryDir,"libxray.so").toString();}
 Process launch(JSONObject config,File ca)throws Exception{
  ProcessBuilder pb=new ProcessBuilder(bin(),"run","-config","stdin:").redirectErrorStream(true);
  if(ca!=null)config.getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings").getJSONObject("tlsSettings").put("certificates",a(o("usage","verify","certificateFile",ca.toString())));
  Process proc=pb.start();try(OutputStream o=proc.getOutputStream()){o.write(config.toString().getBytes(StandardCharsets.UTF_8));}
  Thread drain=new Thread(()->{try(InputStream in=proc.getInputStream()){while(in.read()!=-1){}}catch(Exception ignored){}});drain.setDaemon(true);drain.start();return proc;
 }
 static JSONObject o(Object... v)throws JSONException{return Profile.o(v);}
 static JSONArray a(Object v){return Profile.a(v);}
 void waitPort(int port)throws Exception{
  for(int n=0;n<100;n++){try(Socket s=new Socket()){s.connect(new InetSocketAddress("127.0.0.1",port),200);return;}catch(IOException e){Thread.sleep(40);}}
  throw new Exception("socket not ready");
 }
 static boolean rejectedPassword(int port)throws Exception{
  try(Socket s=new Socket("127.0.0.1",port)){s.setSoTimeout(1500);DataInputStream in=new DataInputStream(s.getInputStream());DataOutputStream out=new DataOutputStream(s.getOutputStream());
   out.write(new byte[]{5,1,2});if(in.readUnsignedByte()!=5||in.readUnsignedByte()!=2)return false;
   out.write(new byte[]{1,4,116,117,110,107,3,98,97,100});return in.readUnsignedByte()==1&&in.readUnsignedByte()!=0;
  }
 }
 static boolean echo(int port,String pass,int dest)throws Exception{
  try(Socket s=new Socket("127.0.0.1",port)){s.setSoTimeout(3500);DataInputStream in=new DataInputStream(s.getInputStream());DataOutputStream out=new DataOutputStream(s.getOutputStream());
   out.write(new byte[]{5,1,2});if(in.readUnsignedByte()!=5||in.readUnsignedByte()!=2)return false;
   byte[] u="tunk".getBytes(StandardCharsets.UTF_8),p=pass.getBytes(StandardCharsets.UTF_8);
   out.writeByte(1);out.writeByte(u.length);out.write(u);out.writeByte(p.length);out.write(p);
   if(in.readUnsignedByte()!=1||in.readUnsignedByte()!=0)return false;
   out.write(new byte[]{5,1,0,1,127,0,0,1});out.writeShort(dest);if(in.readUnsignedByte()!=5||in.readUnsignedByte()!=0)return false;
   in.readUnsignedByte();int atyp=in.readUnsignedByte();int address=atyp==1?4:atyp==4?16:atyp==3?in.readUnsignedByte():0;in.readFully(new byte[address+2]);
   byte[] payload="TUNK-local-0123456789".getBytes(StandardCharsets.UTF_8);out.write(payload);byte[] got=new byte[payload.length];in.readFully(got);return Arrays.equals(got,payload);
  }catch(IOException expected){return false;}
 }
 public void onStart(){
  Process server=null,client=null; Activity activity=null;File cert=null,key=null;ServerSocket echo=null;Bundle out=new Bundle();List<String> passed=new ArrayList<>();int result=Activity.RESULT_CANCELED;
  try{
   int upstream=free();String profile="vless://"+UUID+"@127.0.0.1:"+upstream+"?type=tcp&security=tls&sni=localhost";Profile valid=Profile.parse(profile);
   for(String invalid:new String[]{profile+"&allowInsecure=1",profile.replace("security=tls","security=none"),profile+"&security=tls",profile.replace(UUID,"bad"),profile.replace("type=tcp","type=ws"),profile+"&flow=unknown"}){boolean rejected=false;try{Profile.parse(invalid);}catch(Exception e){rejected=true;}check(rejected,"unsupported profile accepted");}
   passed.add("valid TLS profile and six rejected profiles");
   String base="vless://22222222-1111-4444-8888-222222222222@example.com";
   for(String good:new String[]{base+"?security=tls",base+":8443/?security=tls#Office%20profile",
       "VLESS://22222222-1111-4444-8888-222222222222@vpn.example?security=tls",
       "vless://22222222-1111-4444-8888-222222222222@[2001:db8::1]:443?security=tls&sni=vpn.example",
       base+"?security=tls&type=raw&flow=&headerType=none&allowInsecure=0&alpn=h2%2Chttp%2F1.1",
       base+"?type=tcp&security=tls&allowInsecure=false&encryption=none"}){
    JSONObject tls=Profile.parse(good).config(10808,"synthetic-only").getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings").getJSONObject("tlsSettings");
    check(!tls.optBoolean("allowInsecure",false),"TLS verification relaxed");
    if(good.contains("alpn="))check(tls.getJSONArray("alpn").length()==2&&"h2".equals(tls.getJSONArray("alpn").getString(0))&&"http/1.1".equals(tls.getJSONArray("alpn").getString(1)),"ALPN options lost");
   }
   for(String q:new String[]{"security=tls&","security=tls&&type=tcp","security=tls&sni=%ZZ","security=tls&allowInsecure=1","security=tls&sni=","security=tls&sni=frommitm"}) {
    boolean rejected=false;try{Profile.parse(base+"?"+q);}catch(Profile.ImportError e){rejected=true;}check(rejected,"malformed or unsafe profile accepted");
   }
   for(String mode:new String[]{"reality","none","unknown"}) {
    boolean rejected=false;try{Profile.parse(base+"?security="+mode+"&unrecognized=private-marker");}catch(Profile.ImportError e){rejected=Profile.BAD_SECURITY.equals(e.getMessage())&&!e.getMessage().contains("private-marker");}check(rejected,"unsupported mode not classified");
   }
   passed.add("cross-platform parity: six standard profiles, six malformed/unsafe profiles, three unsupported-mode diagnostics");

   cert=asset("cert.pem");key=asset("key.pem");
   echo=new ServerSocket(0,4,InetAddress.getByName("127.0.0.1"));ServerSocket listener=echo;Thread t=new Thread(()->{while(!listener.isClosed()){try(Socket s=listener.accept()){s.setSoTimeout(3000);byte[] b=new byte[21];new DataInputStream(s.getInputStream()).readFully(b);s.getOutputStream().write(b);}catch(IOException ignored){}}});t.setDaemon(true);t.start();
   server=launch(o("log",o("loglevel","none"),"inbounds",a(o("listen","127.0.0.1","port",upstream,"protocol","vless","settings",o("clients",a(o("id",UUID)),"decryption","none"),"streamSettings",o("network","tcp","security","tls","tlsSettings",o("certificates",a(o("certificateFile",cert.toString(),"keyFile",key.toString())))))),"outbounds",a(o("protocol","freedom","settings",o("finalRules",new JSONArray().put(o("action","allow","network","tcp","ip",a("127.0.0.1/32"),"port",Integer.toString(echo.getLocalPort()))).put(o("action","block")))))),null);
   waitPort(upstream);passed.add("packaged arm64 Xray started in the APK sandbox");
   Context c=getTargetContext();Intent show=new Intent(c,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);activity=startActivitySync(show);
   c.startForegroundService(new Intent(c,ProxyService.class).putExtra("profile",profile));
   for(int i=0;i<150&&ProxyService.endpoint.isEmpty();i++)Thread.sleep(50);
   check(!ProxyService.endpoint.isEmpty(),"app listener not ready");URI local=new URI(ProxyService.endpoint);
   check(rejectedPassword(local.getPort()),"bad SOCKS password accepted");
   check(!Checks.echo(local.getPort(),local.getUserInfo().split(":")[1],echo.getLocalPort()),"untrusted test CA accepted");
   passed.add("real app foreground session starts; wrong password and untrusted TLS rejected");
   c.startService(new Intent(c,ProxyService.class).setAction(ProxyService.STOP));
   for(int i=0;i<100&&!ProxyService.endpoint.isEmpty();i++)Thread.sleep(25);
   boolean closed=false;for(int i=0;i<100&&!closed;i++){try(Socket s=new Socket("127.0.0.1",local.getPort())){Thread.sleep(20);}catch(IOException ok){closed=true;}}check(closed,"port leaked after stop");passed.add("stop closes local port");
   int p=free();client=launch(valid.config(p,"test-only"),cert);waitPort(p);
   for(int i=0;i<10;i++)check(Checks.echo(p,"test-only",echo.getLocalPort()),"trusted loopback TLS/VLESS echo failed");
   passed.add("same app-generated Xray config: authenticated SOCKS -> test-trusted TLS/VLESS -> 10 independent TCP echo sessions");
   result=Activity.RESULT_OK;
  }catch(Throwable e){out.putString("failure",e.getClass().getName()+": "+e.getMessage());}
  finally{if(activity!=null){Activity ac=activity;runOnMainSync(ac::finish);}if(client!=null)client.destroyForcibly();if(server!=null)server.destroyForcibly();if(echo!=null)try{echo.close();}catch(IOException ignored){}if(cert!=null)cert.delete();if(key!=null)key.delete();getTargetContext().stopService(new Intent(getTargetContext(),ProxyService.class));}
  out.putString("passed",String.join("; ",passed));finish(result,out);
 }
}
