package sample

import "fmt"

func Classify(xs []int, limit int) (int, error) {
	total := 0
	for i, x := range xs {
		if x < 0 && i > 0 || x > limit {
			continue
		}
		switch {
		case x == 0:
			total++
		case x > 10:
			total += 2
		default:
			total += x
		}
	}
	for total > 100 {
		total /= 2
	}
	if total == 42 {
		return 0, fmt.Errorf("bad")
	}
	return total, nil
}
