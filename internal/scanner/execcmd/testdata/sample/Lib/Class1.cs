using System;
using System.Globalization;

namespace Lib;

public class Class1
{
    private int _unused;                      // CS0169 / IDE0051
    public static int Mutable = 3;            // CA2211

    public string Fmt(int x) => x.ToString(); // CA1305

    public void Swallow()
    {
        try { int.Parse("x"); }
        catch (Exception) { }                 // CA1031
    }

#pragma warning disable CA1305
    public string Suppressed(int x) => x.ToString();
#pragma warning restore CA1305

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "spike")]
    public void SwallowSuppressed()
    {
        try { int.Parse("y"); }
        catch (Exception) { }
    }

    public string Ok(int x) => x.ToString(CultureInfo.InvariantCulture);
}
