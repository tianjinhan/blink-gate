package challenge

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// Quiz is a server-rendered human question that needs no JavaScript to answer.
type Quiz struct {
	Question string
	Answer   int
}

var englishWords = []struct {
	word string
	n    int
}{
	{"apple", 5}, {"house", 5}, {"cloud", 5}, {"music", 5}, {"river", 5},
	{"garden", 6}, {"forest", 6}, {"bridge", 6}, {"camera", 6}, {"planet", 6},
	{"winter", 6}, {"orange", 6}, {"little", 6}, {"people", 6}, {"window", 6},
}

var numWordEN = []string{
	"", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
	"ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen",
	"seventeen", "eighteen", "nineteen", "twenty",
}

var numWordZH = []string{
	"", "一", "二", "三", "四", "五", "六", "七", "八", "九", "十",
	"十一", "十二", "十三", "十四", "十五", "十六", "十七", "十八", "十九", "二十",
}

// quizFor derives a question deterministically from a ticket's 16-byte seed,
// so the server never has to store it between issuing and verifying.
func quizFor(seed []byte, lang string) Quiz {
	var s uint64 = binary.LittleEndian.Uint64(seed[:8])
	if s == 0 {
		s = 0x9e3779b97f4a7c15
	}
	next := func(n uint64) uint64 {
		s ^= s << 13
		s ^= s >> 7
		s ^= s << 17
		return s % n
	}
	zh := strings.HasPrefix(lang, "zh")

	switch next(6) {
	case 0:
		a, b := 5+next(25), 3+next(17)
		if zh {
			return Quiz{fmt.Sprintf("%d 加 %d 等于多少？", a, b), int(a + b)}
		}
		return Quiz{fmt.Sprintf("What is %d plus %d?", a, b), int(a + b)}
	case 1:
		a, b := 20+next(31), 1+next(15)
		if zh {
			return Quiz{fmt.Sprintf("%d 减 %d 等于多少？", a, b), int(a - b)}
		}
		return Quiz{fmt.Sprintf("What is %d minus %d?", a, b), int(a - b)}
	case 2:
		a, b := 6+next(13), 4+next(9)
		if zh {
			return Quiz{fmt.Sprintf("篮子里有 %d 个苹果，再放进去 %d 个，现在一共有几个？", a, b), int(a + b)}
		}
		return Quiz{fmt.Sprintf("A basket holds %d apples and you put %d more in. How many apples are there now?", a, b), int(a + b)}
	case 3:
		w := englishWords[next(uint64(len(englishWords)))]
		b := 1 + next(12)
		if zh {
			return Quiz{fmt.Sprintf("英文单词「%s」的字母个数加上 %d，是多少？", strings.ToUpper(w.word), b), w.n + int(b)}
		}
		return Quiz{fmt.Sprintf("How many letters are in the word %q? Add %d to that number.", w.word, b), w.n + int(b)}
	case 4:
		idx := 1 + next(20)
		b := 2 + next(11)
		if zh {
			return Quiz{fmt.Sprintf("%s 加上 %d 是多少？", numWordZH[idx], b), int(idx) + int(b)}
		}
		return Quiz{fmt.Sprintf("What is %s plus %d?", numWordEN[idx], b), int(idx) + int(b)}
	default:
		idx := 1 + next(20)
		b := 2 + next(10)
		if zh {
			return Quiz{fmt.Sprintf("%d 减去%s是多少？", int(idx)+int(b), numWordZH[b]), int(idx)}
		}
		return Quiz{fmt.Sprintf("What is %d minus %s?", int(idx)+int(b), numWordEN[b]), int(idx)}
	}
}
