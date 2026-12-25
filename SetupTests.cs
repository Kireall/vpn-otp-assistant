#if DEBUG
using System;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace VpnOtpAssistant;

internal static class SetupTests
{
    internal static void Run()
    {
        var owner = WindowsHello.CreateOwner();
        if (owner.ShowInTaskbar || !owner.ShowActivated || owner.Content != null ||
            owner.Opacity != 0 || owner.WindowStyle != WindowStyle.None || !owner.AllowsTransparency ||
            owner.IsHitTestVisible || owner.Width > 1 || owner.Height > 1)
            throw new InvalidOperationException("Unexpected visible Hello owner");
        owner.Close();
        var root = Directory.CreateTempSubdirectory("VpnOtpAssistant-Setup-");
        var vault = new Vault(root.FullName);
        try
        {
            var setup = new SetupWindow(vault, "", false, false);
            if (setup.Enable.IsEnabled || setup.AutoStart) throw new InvalidOperationException("Initial selection");
            setup.Profile.Text = "Synthetic test only";
            var surface = (ScrollViewer)setup.Content;
            surface.Background = setup.Background;
            surface.Measure(new Size(520, 700));
            surface.Arrange(new Rect(0, 0, 520, surface.DesiredSize.Height));
            surface.UpdateLayout();
            if (setup.Enable.IsEnabled) throw new InvalidOperationException("Key required");
            var render = new RenderTargetBitmap(520, (int)Math.Ceiling(surface.ActualHeight), 96, 96, PixelFormats.Pbgra32);
            render.Render(surface);
            var png = new PngBitmapEncoder();
            png.Frames.Add(BitmapFrame.Create(render));
            using (var f = File.Create(Path.Combine(AppContext.BaseDirectory, "setup-test.png"))) png.Save(f);
            setup.Close();
            if (vault.Exists) throw new InvalidOperationException("Settings written on cancel");
        }
        finally { root.Delete(); }
    }
}
#endif
