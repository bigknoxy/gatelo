package runner

import (
	"errors"
	"fmt"
)

// OutputConverter is implemented by adapters whose engine writes a format other
// than SARIF, such as JSON. Convert receives the engine's complete output (at
// most the SARIF size limit) and the analysed root, and returns SARIF, which is
// then checked exactly as SARIF from the engine would be. An error fails the
// run. So does an empty document: a converter never yields zero findings by
// accident.
type OutputConverter interface {
	Convert(raw []byte, root string) ([]byte, error)
}

// readConvertedDoc reads the engine's output at path, converts it with c, and
// checks the result as readSARIFDoc checks SARIF.
func readConvertedDoc(path, root, engine string, rawPaths bool, c OutputConverter) (sarifDoc, error) {
	raw, err := readSARIFFile(path)
	if err != nil {
		return sarifDoc{}, err
	}
	data, err := c.Convert(raw, root)
	if err != nil {
		return sarifDoc{}, fmt.Errorf("convert: %s", reasonText(err.Error()))
	}
	if len(data) == 0 {
		return sarifDoc{}, errors.New("convert: converter produced no SARIF")
	}
	return parseSARIFDoc(data, root, engine, rawPaths)
}
