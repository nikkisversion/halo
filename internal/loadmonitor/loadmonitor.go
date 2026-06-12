package loadmonitor

import (
	"errors"
	"fmt"
	"os"
)

// LoadProvider abstracts system telemetry extraction.
type LoadProvider interface {
	CurrentLoad() (float64, error)
}

type ProcLoadMonitor struct {
	procPath string
}

func NewProcLoadMonitor() *ProcLoadMonitor {
	return &ProcLoadMonitor{
		procPath: "/proc/loadavg",
	}
}

func (p *ProcLoadMonitor) CurrentLoad() (float64, error) {

	file, err := os.Open(p.procPath)
	if err != nil {
		return 0, fmt.Errorf("Failed to open %s: %w", p.procPath, err)
	}

	defer file.Close()

	// Allocate a 32-byte buffer directly on the stack.
	// /proc/loadavg output is in the format: "0.15 0.08 0.05 1/150 12345\n"
	var buf [32]byte
	n, err := file.Read(buf[:])
	if err != nil && n == 0 {
		return 0, fmt.Errorf("Failed to read %s: %w", p.procPath, err)
	}

	return parseRawLoad(buf[:n])

}

// parseRawLoad: manually parses the byte slice to extract the 1 minute load avg as float64
// the 1 minute load avg is the first number in the format: "0.15 0.08 0.05 1/150 12345\n"
// maintain 0-allocation to not spike already constrained resources: avoid strings and string manipulations
func parseRawLoad(b []byte) (float64, error) {

	i := 0

	// skip any leading whitespaces
	for i < len(b) && b[i] == ' ' {
		i++
	}

	if i >= len(b) {
		return 0, errors.New("empty or invalid loadavg data")
	}

	var val float64 // final 1 min load avg value
	var decimalMultiplier float64 = 1.0
	hasDecimal := false

	for i < len(b) {

		c := b[i]

		if c == ' ' {
			// hitting the first space character means we have passed the 1 min load avg
			break
		}

		if c == '.' {
			hasDecimal = true
			i++
			continue
		}

		// c should be a number
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("malformed loadavg byte: %q", c)
		}

		digit := float64(c - '0')
		if !hasDecimal {
			val = (val * 10.0) + digit
		} else {
			decimalMultiplier = decimalMultiplier * 0.1
			val = val + (digit * decimalMultiplier)
		}
		i++
	}
	return val, nil
}
