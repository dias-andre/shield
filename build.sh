echo "Building shield service..."
go build -tags debug -o target/shieldd ./cmd/shieldd
echo "Ok!"
echo "Building shield CLI..."
go build -o target/cli ./cmd/shield
echo "Ok!"
