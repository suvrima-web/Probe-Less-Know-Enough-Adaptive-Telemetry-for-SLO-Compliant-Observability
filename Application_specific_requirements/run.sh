#!/bin/bash

# 1. Check if an argument was provided
if [ $# -eq 0 ]; then
    echo "Usage: $0 <directory_path>"
    exit 1
fi

# 2. Assign argument to a variable
DIR_PATH=$1

# 3. Check if the directory actually exists
if [ ! -d "$DIR_PATH" ]; then
    echo "Error: Directory '$DIR_PATH' does not exist."
    exit 1
fi

# 4. Define the file paths
FILE_A="$DIR_PATH/intent.txt"
FILE_B="$DIR_PATH/metadata.txt"

# 5. Check if the specific files exist inside that directory
if [[ -f "$FILE_A" && -f "$FILE_B" ]]; then
    echo "Running ./main with $FILE_A and $FILE_B..."
    sudo ./main "$FILE_A" "$FILE_B"
else
    echo "Error: intent.txt or metadata.txt not found in $DIR_PATH"
    exit 1
fi