
# Build and run
.PHONY: run
run: otp
	@./otp -l

# Build
.PHONY: build
build: otp

otp: main.c
	@echo "Building..."
	gcc *.c -o otp
	@echo "Done building."
	@echo "================================="

# Clean
.PHONY: clean
clean:
	@echo "Cleaning..."
	rm -rf otp
	@echo "Done cleaning."

# Show the help message
.PHONY: help
help:
	@echo "Usage: make [command]"
	@echo "Commands:"
	@echo "  help        Show this help message."
	@echo "  build       Build source and binary files."
	@echo "  clean       Clean up all the build files."
	@echo "  install     Install otp to system."
	@echo "  remove      Remove otp from the system."

# Install
.PHONY: install
install: build
	cp otp /home/user/bin/

# Remove
.PHONY: remove
remove:
	rm /home/user/bin/otp

