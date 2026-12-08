using System;
namespace Sample {
  public class C {
    public int Classify(int[] xs, int limit) {
      int total = 0;
      for (int i = 0; i < xs.Length; i++) {
        int x = xs[i];
        if (x < 0 && i > 0 || x > limit) { continue; }
        switch (x) {
          case 0: total++; break;
          case 10: total += 2; break;
          default: total += x; break;
        }
      }
      while (total > 100) { total /= 2; }
      try { if (total == 42) throw new Exception("bad"); }
      catch (Exception) { return 0; }
      return total;
    }
  }
}
