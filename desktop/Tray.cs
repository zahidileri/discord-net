using System;
using System.IO;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Threading;
using System.Windows.Forms;
using System.Reflection;
using System.Runtime.InteropServices;

[assembly: AssemblyProduct("Discord Net")]
[assembly: AssemblyTitle("Discord Net")]
[assembly: AssemblyVersion("0.2.0.8")]
[assembly: AssemblyInformationalVersion("0.2.0-alpha.8")]

sealed class PowerButton : Button {
    public bool Active;
    bool hover;
    public PowerButton() {
        SetStyle(ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        Cursor = Cursors.Hand;
        Font = new Font("Segoe UI", 13, FontStyle.Bold);
        FlatStyle = FlatStyle.Flat;
        TabStop = true;
    }
    protected override void OnMouseEnter(EventArgs e) { hover=true; Invalidate(); base.OnMouseEnter(e); }
    protected override void OnMouseLeave(EventArgs e) { hover=false; Invalidate(); base.OnMouseLeave(e); }
    protected override void OnResize(EventArgs e) {
        base.OnResize(e);
        using (var shape=new GraphicsPath()) {
            shape.AddEllipse(ClientRectangle);
            Region = new Region(shape);
        }
    }
    protected override void OnPaint(PaintEventArgs e) {
        var g=e.Graphics;
        g.SmoothingMode=SmoothingMode.AntiAlias;
        g.Clear(Parent.BackColor);
        float scale=Width/192f;
        g.ScaleTransform(scale,scale);
        Color color = Active ? Color.FromArgb(79,227,187) : Color.FromArgb(143,151,255);
        if (!Enabled) color=Color.FromArgb(137,147,170);
        using(var ring=new Pen(Color.FromArgb(56,color),2))
        using(var rim=new Pen(color,hover && Enabled ? 4 : 2))
        using(var shade=new LinearGradientBrush(new Rectangle(0,0,192,192),
            Color.FromArgb(hover && Enabled ? 78 : 48,color), Color.FromArgb(25,30,46),90f))
        using(var power=new Pen(color,5)) {
            g.DrawEllipse(ring,3,3,186,186);
            g.FillEllipse(shade,12,12,168,168);
            g.DrawEllipse(rim,12,12,168,168);
            power.StartCap=power.EndCap=LineCap.Round;
            g.DrawArc(power,75,55,42,42,-52,284);
            g.DrawLine(power,96,49,96,73);
            if (Focused && ShowFocusCues) g.DrawEllipse(Pens.White,7,7,178,178);
        }
        g.ResetTransform();
        TextRenderer.DrawText(g,Text,Font,new Rectangle(0,(int)(106*scale),Width,(int)(32*scale)),
            Color.White,TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
    }
}

sealed class Desktop : Form {
    const string AppName="Discord Net";
    const string Channel=@"Local\DiscordNet.UI.";
    readonly NotifyIcon tray=new NotifyIcon();
    readonly ContextMenuStrip menu=new ContextMenuStrip();
    readonly ToolStripMenuItem toggle=new ToolStripMenuItem();
    readonly PowerButton action=new PowerButton();
    readonly Label status=new Label(), detail=new Label();
    readonly System.Windows.Forms.Timer timer=new System.Windows.Forms.Timer();
    readonly EventWaitHandle show=new EventWaitHandle(false,EventResetMode.AutoReset,Channel+"Show");
    readonly EventWaitHandle disconnect=new EventWaitHandle(false,EventResetMode.AutoReset,Channel+"Disconnect");
    readonly Stopwatch elapsed=new Stopwatch();
    readonly string root=AppDomain.CurrentDomain.BaseDirectory;
    Process worker;
    string folder;
    DateTime sessionStart, sessionEnd;
    bool closing,stopping,ready,launching,forceClose;

    [STAThread]
    static int Main(string[] args) {
        if (args.Length > 0 && (args[0] == "/session" || args[0] == "/watch" || args[0] == "/restore")) return Session.Run(args);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        try {
            bool first;
            using(var single=new Mutex(true,Channel+"Instance",out first)) {
                bool stop=args.Length==1 && args[0]=="/disconnect";
                if (!first || stop) {
                    EventWaitHandle signal;
                    if(!EventWaitHandle.TryOpenExisting(Channel+(stop?"Disconnect":"Show"),out signal)) return 1;
                    using(signal) signal.Set();
                    return 0;
                }
                using(var app=new Desktop()) {
                    if(args.Length==1 && args[0]=="/connect")
                        app.Shown+=delegate { app.BeginInvoke(new Action(app.action.PerformClick)); };
                    Application.Run(app);
                }
            }
            return 0;
        } catch(Exception ex) {
            MessageBox.Show(ex.Message, AppName, MessageBoxButtons.OK,MessageBoxIcon.Error);
            return 1;
        }
    }

    void LabelAt(Label item,int y,int h,float size,Color color,string text,bool bold) {
        item.SetBounds(10,y,380,h);
        item.Font=new Font("Segoe UI",size,bold?FontStyle.Bold:FontStyle.Regular);
        item.ForeColor=color;
        item.TextAlign=ContentAlignment.MiddleCenter;
        item.Text=text;
        Controls.Add(item);
    }

    Desktop() {
        Text=AppName;
        Icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        BackColor=Color.FromArgb(17,21,33);
        StartPosition=FormStartPosition.CenterScreen;
        FormBorderStyle=FormBorderStyle.FixedSingle;
        MaximizeBox=false;
        AutoScaleDimensions=new SizeF(96,96);
        AutoScaleMode=AutoScaleMode.Dpi;
        ClientSize=new Size(400,440);
        LabelAt(new Label(),25,44,19,Color.White,AppName,true);
        LabelAt(status,70,28,11,Color.LightGray,"",false);
        action.SetBounds(104,124,192,192);
        action.Click+=delegate { Toggle(); };
        Controls.Add(action);
        LabelAt(detail,337,50,10,Color.FromArgb(181,190,211),"",false);
        LabelAt(new Label(),397,24,9,Color.FromArgb(142,151,178),"DNS + TLS",false);
        AcceptButton=action;
        tray.Icon=Icon;
        tray.DoubleClick+=delegate { Reveal(); };
        menu.Items.Add("Open Discord Net",null,delegate { Reveal(); });
        toggle.Click+=delegate { Toggle(); };
        menu.Items.Add(toggle);
        menu.Items.Add("Create update report", null, delegate {
            if (worker != null || sessionEnd == default(DateTime)) {
                MessageBox.Show(this,"Select Disconnect after the update attempt, then try again.",AppName);
                return;
            }
            if (MessageBox.Show(this,"Read Discord Stable updater logs for this session and save local event counts? No raw lines are copied or uploaded.",
                AppName,MessageBoxButtons.YesNo,MessageBoxIcon.Question) != DialogResult.Yes) return;
            try {
                UpdateReport.Save(folder, sessionStart, sessionEnd);
                Process.Start(new ProcessStartInfo(folder) { UseShellExecute=true });
            } catch (Exception ex) { MessageBox.Show(this,ex.Message,AppName); }
        });
        menu.Items.Add("Open session logs",null,delegate {
            if (folder == null || !Directory.Exists(folder)) {
                MessageBox.Show(this,"Start a session first.",AppName);
                return;
            }
            try { Process.Start(new ProcessStartInfo(folder) { UseShellExecute=true }); }
            catch (System.ComponentModel.Win32Exception ex) { MessageBox.Show(this,ex.Message,AppName); }
        });
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit",null,delegate { Close(); });
        tray.ContextMenuStrip=menu;
        tray.Visible=true;
        Resize+=delegate { if(WindowState==FormWindowState.Minimized) Hide(); };
        timer.Interval=350;
        timer.Tick+=delegate { Tick(); };
        timer.Start();
        RefreshState();
    }

    void Reveal() { Show(); WindowState=FormWindowState.Normal; Activate(); }
    void RefreshState() {
        action.Active=ready;
        action.Enabled=toggle.Enabled=!stopping && !launching;
        action.Text=toggle.Text=stopping ? "Disconnecting" : launching ? "Starting" : worker!=null ? "Disconnect" : "Connect";
        status.Text=stopping ? "Disconnecting…" : ready ? "Services ready" : worker!=null || launching ? "Connecting…" : "Disconnected";
        status.ForeColor=ready && !stopping ? Color.FromArgb(79,227,187) : Color.FromArgb(182,190,218);
        tray.Text=AppName+" • "+status.Text;
        detail.Text=stopping ? "Restoring network settings…" : ready ? Duration() :
            worker!=null || launching ? "Starting DNS and TLS services…" : "Select Connect to get started.\nWindows will ask for administrator approval.";
        action.Invalidate();
    }
    string Duration() {
        var t=elapsed.Elapsed;
        return String.Format("{0:00}:{1:00}:{2:00}\nOpen Discord to check for updates.",(long)t.TotalHours,t.Minutes,t.Seconds);
    }
    void Toggle() {
        if(stopping || launching) return;
        if(worker!=null) { Stop(); return; }
        launching=true;
        RefreshState();
        try {
            string id=Guid.NewGuid().ToString("N");
            sessionStart=DateTime.UtcNow;
            sessionEnd=default(DateTime);
            folder=Path.Combine(root,"measurements","tray-"+id);
            Directory.CreateDirectory(folder);
            using(var self=Process.GetCurrentProcess()) {
                var info=new ProcessStartInfo(Application.ExecutablePath,"/session "+id+" "+self.Id+" "+self.StartTime.ToFileTimeUtc()) {
                    WorkingDirectory=root, UseShellExecute=true, Verb="runas", WindowStyle=ProcessWindowStyle.Hidden
                };
                worker=Process.Start(info);
                if(worker==null) throw new InvalidOperationException("Could not start the launcher.");
            }
        } catch(System.ComponentModel.Win32Exception ex) {
            if(ex.NativeErrorCode!=1223) MessageBox.Show(this,ex.Message,AppName);
        } catch(Exception ex) { MessageBox.Show(this,ex.Message,AppName); }
        finally { launching=false; RefreshState(); }
    }
    void Stop() {
        if(stopping || worker==null) return;
        stopping=true;
        RefreshState();
        try { File.WriteAllText(Path.Combine(folder,"quit"),""); }
        catch(Exception) { forceClose=true; Close(); } // Supervisor monitors our process too.
    }
    void Tick() {
        if(show.WaitOne(0)) Reveal();
        if(disconnect.WaitOne(0)) Stop();
        if(worker==null) return;
        if(worker.HasExited) {
            sessionEnd=DateTime.UtcNow;
            bool error=worker.ExitCode!=0 || !stopping;
            worker.Dispose(); worker=null;
            ready=stopping=false;
            elapsed.Reset();
            RefreshState();
            if(error) {
                Reveal();
                string reason="Could not connect or lost the connection.";
                string log=Path.Combine(folder,"error.txt");
                try { if(File.Exists(log)) reason=File.ReadAllText(log); }
                catch(IOException) {} catch(UnauthorizedAccessException) {}
                MessageBox.Show(this,reason+"\n\nLog folder\n"+folder,AppName,MessageBoxButtons.OK,MessageBoxIcon.Warning);
            }
            if(closing) Close();
            return;
        }
        if(stopping) return;
        if(!ready && File.Exists(Path.Combine(folder,"ready.json"))) {
            ready=true; elapsed.Restart(); RefreshState();
        }
        if(ready) detail.Text=Duration();
    }
    protected override void OnFormClosing(FormClosingEventArgs e) {
        if(!forceClose && worker!=null && e.CloseReason==CloseReason.UserClosing && !closing) {
            e.Cancel=true; closing=true; Stop();
        } else if(!forceClose && worker!=null && stopping && !worker.HasExited && e.CloseReason==CloseReason.UserClosing) {
            e.Cancel=true;
        }
        base.OnFormClosing(e);
    }
    protected override void Dispose(bool disposing) {
        if(disposing) {
            timer.Dispose(); tray.Visible=false; tray.Dispose(); menu.Dispose();
            show.Dispose(); disconnect.Dispose();
            if(worker!=null) worker.Dispose();
        }
        base.Dispose(disposing);
    }
}
