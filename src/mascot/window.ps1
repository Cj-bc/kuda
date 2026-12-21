$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework
[xml]$layout = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        Title="Kuda" Width="236" Height="240" ResizeMode="NoResize"
        WindowStyle="None" AllowsTransparency="True" Background="Transparent"
        Topmost="True" ShowInTaskbar="False" ShowActivated="False">
    <Grid>
        <Border VerticalAlignment="Top" HorizontalAlignment="Center" MaxWidth="230"
                Padding="14,6" CornerRadius="15" Background="#F5FFF9ED"
                BorderBrush="#85D6B891" BorderThickness="1">
            <StackPanel>
                <TextBlock Name="Watch" TextTrimming="CharacterEllipsis" TextAlignment="Center"
                           Foreground="#10746e" FontSize="13" FontWeight="Bold"/>
                <TextBlock Name="Status" Text="診断中…" TextAlignment="Center"
                           Foreground="#442d35" FontSize="16" FontWeight="Bold"/>
                <ProgressBar Name="Bar" Height="3" Margin="0,4,0,0"
                             IsIndeterminate="True" Foreground="#10746e"/>
            </StackPanel>
        </Border>
        <Ellipse Width="112" Height="15" VerticalAlignment="Bottom"
                 Margin="0,0,0,14" Fill="#4334212B"/>
        <Viewport3D Height="180" VerticalAlignment="Bottom">
            <Viewport3D.Camera>
                <OrthographicCamera Position="0,3.62,10" LookDirection="0,-0.18,-1"
                                    UpDirection="0,1,0" Width="6.2"/>
            </Viewport3D.Camera>
            <ModelVisual3D>
                <ModelVisual3D.Content>
                    <Model3DGroup>
                        <AmbientLight Color="#999999"/>
                        <DirectionalLight Color="#ADADAD" Direction="0.42,-0.75,-0.51"/>
                    </Model3DGroup>
                </ModelVisual3D.Content>
            </ModelVisual3D>
            <ModelVisual3D Name="Fox"/>
        </Viewport3D>
    </Grid>
</Window>
'@
$window = [Windows.Markup.XamlReader]::Load([System.Xml.XmlNodeReader]::new($layout))
$window.FindName('Watch').Text = $env:KUDA_WATCH

# WS_EX_TRANSPARENT and WS_EX_NOACTIVATE keep input on the application underneath.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class KudaOverlay {
    [DllImport("user32.dll")] static extern int GetWindowLong(IntPtr hwnd, int index);
    [DllImport("user32.dll")] static extern int SetWindowLong(IntPtr hwnd, int index, int value);
    public static void PassThrough(IntPtr hwnd) {
        SetWindowLong(hwnd, -20, GetWindowLong(hwnd, -20) | 0x20 | 0x08000000);
    }
}
'@
$window.Add_SourceInitialized({
    [KudaOverlay]::PassThrough([Windows.Interop.WindowInteropHelper]::new($window).Handle)
})

# Revolve each profile around Y, sharing one frozen mesh per shape.
function New-FoxMesh($profile) {
    $mesh = [Windows.Media.Media3D.MeshGeometry3D]::new()
    for ($row = 0; $row -lt $profile.Count; $row++) {
        $height, $radius = $profile[$row]
        for ($i = 0; $i -lt 8; $i++) {
            $angle = $i * [Math]::PI / 4
            $mesh.Positions.Add([Windows.Media.Media3D.Point3D]::new(
                $radius * [Math]::Sin($angle), $height, $radius * [Math]::Cos($angle)))
            if (!$row) { continue }
            $a = ($row - 1) * 8 + $i
            $b = ($row - 1) * 8 + ($i + 1) % 8
            if ($profile[$row-1][1]) {
                foreach ($index in @($a, $b, ($b+8))) { $mesh.TriangleIndices.Add($index) }
            }
            if ($radius) {
                foreach ($index in @($a, ($b+8), ($a+8))) { $mesh.TriangleIndices.Add($index) }
            }
        }
    }
    $mesh.Freeze()
    return $mesh
}

$model = ConvertFrom-Json -InputObject $env:KUDA_FOX
$meshes = @{}
foreach ($profile in $model.profiles.PSObject.Properties) {
    $meshes[$profile.Name] = New-FoxMesh $profile.Value
}
$fox = [Windows.Media.Media3D.Model3DGroup]::new()
$yaw = [Windows.Media.Media3D.AxisAngleRotation3D]::new([Windows.Media.Media3D.Vector3D]::new(0,1,0), 0)
$fox.Transform = [Windows.Media.Media3D.RotateTransform3D]::new($yaw)
$motion = @{}
foreach ($part in $model.parts) {
    $bone, $shape, $color, $x, $y, $z, $w, $h, $d = $part
    if (!$motion.ContainsKey($bone)) {
        $motion[$bone] = [Windows.Media.Media3D.TranslateTransform3D]::new()
    }
    $material = [Windows.Media.Media3D.DiffuseMaterial]::new([Windows.Media.Brush]$model.colors.$color)
    $piece = [Windows.Media.Media3D.GeometryModel3D]::new($meshes[$shape], $material)
    $transform = [Windows.Media.Media3D.Transform3DGroup]::new()
    $transform.Children.Add([Windows.Media.Media3D.ScaleTransform3D]::new($w,$h,$d))
    $transform.Children.Add([Windows.Media.Media3D.TranslateTransform3D]::new($x,$y,$z))
    $transform.Children.Add($motion[$bone])
    $piece.Transform = $transform
    $fox.Children.Add($piece)
}
$window.FindName('Fox').Content = $fox

function Move-Fox([double]$t) {
    $area = [Windows.SystemParameters]::WorkArea
    $range = [Math]::Max(0.0, ($area.Width - $window.Width) / 2)
    $phase = $t * 135 / [Math]::Max(160.0, $range)
    $distance = $range * [Math]::Sin($phase)
    $window.Left = $area.Left + $range + $distance
    $window.Top = $area.Bottom - $window.Height - 14 - 12 * [Math]::Sin(2*$phase)
    $yaw.Angle = 61 * [Math]::Tanh(8 * [Math]::Cos($phase))
    $stride = $distance / 8
    $swing = 0.27 * [Math]::Sin($stride)
    $lift = 0.19 * [Math]::Cos($stride)
    $motion.a.OffsetZ = $swing
    $motion.b.OffsetZ = -$swing
    $motion.a.OffsetY = [Math]::Max(0.0, $lift)
    $motion.b.OffsetY = [Math]::Max(0.0, -$lift)
    $motion.body.OffsetY = 0.07 * [Math]::Abs([Math]::Cos($stride))
    $motion.head.OffsetY = 1.5 * $motion.body.OffsetY
    $motion.tail.OffsetX = 0.36 * [Math]::Sin(4*$t)
    $motion.tail.OffsetY = $motion.body.OffsetY + 0.1 * [Math]::Sin(5*$t)
}

$inputStream = [Console]::OpenStandardInput()
$buffer = [byte[]]::new(1)
$read = $inputStream.ReadAsync($buffer, 0, 1)
$clock = [Diagnostics.Stopwatch]::StartNew()
$timer = [Windows.Threading.DispatcherTimer]::new()
$timer.Interval = [TimeSpan]::FromMilliseconds(33)
$timer.Add_Tick({
    if (!$read.IsCompleted) {
        Move-Fox $clock.Elapsed.TotalSeconds
        return
    }
    if ($read.IsFaulted -or !$read.Result -or !$clock.IsRunning) {
        $timer.Stop()
        $window.Close()
        return
    }
    $clock.Stop()
    $yaw.Angle = 0
    foreach ($joint in $motion.Values) {
        $joint.OffsetX = $joint.OffsetY = $joint.OffsetZ = 0
    }
    $window.FindName('Bar').Visibility = 'Collapsed'
    $status = $window.FindName('Status')
    if ($buffer[0] -eq 49) {
        $status.Text = '診断完了'
        $status.Foreground = '#10746e'
    } else {
        $status.Text = '診断に失敗'
        $status.Foreground = '#b33a28'
    }
    $timer.Interval = [TimeSpan]::FromSeconds(3)
})
Move-Fox 0
$timer.Start()
$null = $window.ShowDialog()
