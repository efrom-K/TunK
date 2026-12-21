package app.tunk.mobile;
import android.app.*;
import android.content.*;
import android.os.*;
import android.text.InputType;
import android.view.*;
import android.widget.*;
import android.graphics.Color;
public final class MainActivity extends Activity {
 LinearLayout layout;EditText key;Button toggle,copy;TextView status,detail;
 int dp(float x){return (int)(getResources().getDisplayMetrics().density*x+.5f);}
 TextView label(String t,int size){TextView v=new TextView(this);v.setText(t);v.setTextSize(size);v.setTextColor(0xff242e31);layout.addView(v);return v;}
 void gap(int h){Space s=new Space(this);layout.addView(s,1,dp(h));}
 private final BroadcastReceiver receiver=new BroadcastReceiver(){public void onReceive(Context c,Intent i){render();}};
 public void onCreate(Bundle b){super.onCreate(b);
  getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
  ScrollView sc=new ScrollView(this);sc.setFillViewport(true);sc.setBackgroundColor(0xfff3f4ed);
  layout=new LinearLayout(this);layout.setOrientation(LinearLayout.VERTICAL);sc.addView(layout);
  sc.setOnApplyWindowInsetsListener((v,ins)->{int pad=dp(22);layout.setPadding(pad,pad+ins.getSystemWindowInsetTop(),pad,pad+ins.getSystemWindowInsetBottom());return ins;});
  setContentView(sc);label("TunK",36);gap(6);label("A local proxy for the apps you choose.",17);gap(24);
  label("VLESS profile",14);key=new EditText(this);key.setSingleLine(true);key.setSaveEnabled(false);key.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
  key.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD|InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);key.setHint("vless://…");layout.addView(key);
  label("TCP + TLS only. Paste a key from a server you control or have permission to use.",14);gap(16);
  toggle=new Button(this);layout.addView(toggle);toggle.setOnClickListener(v->{if(active()){startService(new Intent(this,ProxyService.class).setAction(ProxyService.STOP));return;}
   String p=key.getText().toString();try{Profile.parse(p);}catch(Exception e){key.setError("Use a valid standard VLESS TCP/TLS link.");return;}
   try{startForegroundService(new Intent(this,ProxyService.class).putExtra("profile",p));key.setText("");toggle.setEnabled(false);}catch(RuntimeException e){status.setText("Android could not start the session.");}
  });
  gap(16);status=label("",22);detail=label("",15);detail.setTextIsSelectable(true);gap(12);
  copy=new Button(this);copy.setText("Copy local proxy URL");layout.addView(copy);copy.setOnClickListener(v->{
   String e=ProxyService.endpoint;if(e.isEmpty())return;
   ClipData clip=ClipData.newPlainText("TunK local proxy",e);
   if(Build.VERSION.SDK_INT>=33){PersistableBundle flags=new PersistableBundle();flags.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE,true);clip.getDescription().setExtras(flags);}
   getSystemService(ClipboardManager.class).setPrimaryClip(clip);Toast.makeText(this,"Copied. The URL expires when this session stops.",Toast.LENGTH_SHORT).show();
  });
  if(Build.VERSION.SDK_INT>=33&&checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)!=android.content.pm.PackageManager.PERMISSION_GRANTED)
   requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS},1);
  render();
 }
 boolean active(){return ProxyService.status.equals(ProxyService.ON)||ProxyService.status.equals(ProxyService.START);}
 void render(){String e=ProxyService.endpoint;boolean on=ProxyService.status.equals(ProxyService.ON)&&!e.isEmpty();
  status.setText(ProxyService.status);toggle.setText(active()?"Stop proxy":"Start proxy");toggle.setEnabled(true);key.setEnabled(!active());copy.setVisibility(on?View.VISIBLE:View.GONE);
  detail.setText(on?"SOCKS5 · "+e.substring(e.lastIndexOf('@')+1)+"\nCopy the session URL into a SOCKS5-capable app. Readiness is local; upstream TLS is checked on the first request.":"This is not a device-wide VPN. Keys are not saved. Swipe the app away to stop.");}
 protected void onStart(){super.onStart();IntentFilter f=new IntentFilter(ProxyService.CHANGE);if(Build.VERSION.SDK_INT>=33)registerReceiver(receiver,f,Context.RECEIVER_NOT_EXPORTED);else registerReceiver(receiver,f);render();}
 protected void onStop(){unregisterReceiver(receiver);super.onStop();}
}
