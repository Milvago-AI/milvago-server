package app

import (
	"archive/zip"
	"io"
	"os"
)

// The server runs on Linux. Keep an anonymous private file so a failed or
// interrupted request cannot leave a provisioning token in the temp directory.
type macOSDownloadArchive struct {
	file *os.File
	zip  *zip.Writer
	pkg  io.Writer
	size int64
}

func newMacOSDownloadFile() (*os.File, error) {
	file, err := os.CreateTemp("", "milvago-macos-*")
	if err != nil {
		return nil, err
	}
	if err := os.Remove(file.Name()); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func newMacOSDownloadArchive() (*macOSDownloadArchive, error) {
	file, err := newMacOSDownloadFile()
	if err != nil {
		return nil, err
	}
	writer := zip.NewWriter(file)
	pkg, err := writer.CreateHeader(&zip.FileHeader{Name: "milvago-macos-installer.pkg", Method: zip.Store})
	if err != nil {
		file.Close()
		return nil, err
	}
	return &macOSDownloadArchive{file: file, zip: writer, pkg: pkg}, nil
}

func (a *macOSDownloadArchive) finish(provision []byte) error {
	header := &zip.FileHeader{Name: "milvago-provision.json", Method: zip.Store}
	header.SetMode(0600)
	entry, err := a.zip.CreateHeader(header)
	if err != nil {
		return err
	}
	if _, err = entry.Write(provision); err != nil {
		return err
	}
	if err = a.zip.Close(); err != nil {
		return err
	}
	a.size, err = a.file.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	_, err = a.file.Seek(0, io.SeekStart)
	return err
}
