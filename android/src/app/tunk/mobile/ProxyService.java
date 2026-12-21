package app.tunk.mobile;
import android.app.*;
import android.content.*;
import android.os.IBinder;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
public final class ProxyService extends Service {
 static final String CHANGE="app.tunk.mobile.STATE",STOP="stop";
 static final String OFF="Stopped",START="Starting local proxy…",ON="Local proxy ready";
 static volatile String status=OFF, endpoint="";
 private volatile Process child; private volatile boolean closing; private boolean started;
 private Thread worker;
 private void state(String value,String url){endpoint=url;status=value;sendBroadcast(new Intent(CHANGE).setPackage(getPackageName()));}
 public IBinder onBind(Intent i){return null;}
 private Notification notification(){
  NotificationManager n=getSystemService(NotificationManager.class);
  n.createNotificationChannel(new NotificationChannel("session","Proxy session",NotificationManager.IMPORTANCE_LOW));
  return new Notification.Builder(this,"session").setSmallIcon(android.R.drawable.stat_sys_upload_done).setContentTitle("TunK local proxy").setContentText("Only explicitly configured apps use this proxy.")
   .setContentIntent(PendingIntent.getActivity(this,0,new Intent(this,MainActivity.class),PendingIntent.FLAG_IMMUTABLE))
   .addAction(new Notification.Action.Builder(null,"Stop",PendingIntent.getService(this,1,new Intent(this,ProxyService.class).setAction(STOP),PendingIntent.FLAG_IMMUTABLE)).build()).setOngoing(true).build();
 }
 public int onStartCommand(Intent intent,int flags,int id){
  if(intent==null||STOP.equals(intent.getAction())){halt();stopSelf();return START_NOT_STICKY;}
  if(started)return START_NOT_STICKY; started=true;startForeground(1,notification());
  String uri=intent.getStringExtra("profile");state(START,"");
  worker=new Thread(()->{
   String finalState="Could not start the local proxy.";
   try{
    Profile p=Profile.parse(uri);String pass=UUID.randomUUID().toString();
    int port;try(ServerSocket s=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))){port=s.getLocalPort();}
    String bin=new File(getApplicationInfo().nativeLibraryDir,"libxray.so").getPath();
    Process proc=new ProcessBuilder(bin,"run","-config","stdin:").redirectErrorStream(true).start();
    synchronized(this){if(closing){proc.destroyForcibly();return;}child=proc;}
    Thread drain=new Thread(()->{try(InputStream in=proc.getInputStream()){byte[] b=new byte[1024];while(in.read(b)!=-1){}}catch(IOException ignored){}},"TunK-output");drain.setDaemon(true);drain.start();
    try(OutputStream out=proc.getOutputStream()){out.write(p.config(port,pass).toString().getBytes(StandardCharsets.UTF_8));}
    boolean ready=false;
    for(int i=0;i<100&&!closing&&proc.isAlive();i++){
     try(Socket s=new Socket()){s.connect(new InetSocketAddress("127.0.0.1",port),200);s.setSoTimeout(350);s.getOutputStream().write(new byte[]{5,1,2});InputStream in=s.getInputStream();ready=in.read()==5&&in.read()==2;}catch(IOException ignored){}
     if(ready)break;Thread.sleep(50);
    }
    if(!ready||closing)throw new IOException();
    synchronized(this){if(closing)return; state(ON,"socks5://tunk:"+pass+"@127.0.0.1:"+port);}
    proc.waitFor();finalState="Proxy stopped unexpectedly.";
   }catch(Exception ignored){}finally{ synchronized(this){if(child!=null)child.destroyForcibly();child=null;if(!closing)state(finalState,"");}stopSelf();}
  },"TunK-session");worker.start();return START_NOT_STICKY;
 }
 private synchronized void halt(){closing=true; if(child!=null)child.destroyForcibly();if(worker!=null)worker.interrupt();state(OFF,"");}
 public void onDestroy(){synchronized(this){boolean active=status.equals(ON)||status.equals(START)||closing;if(active)halt();}stopForeground(STOP_FOREGROUND_REMOVE);super.onDestroy();}
 public void onTaskRemoved(Intent i){halt();stopSelf();}
}
