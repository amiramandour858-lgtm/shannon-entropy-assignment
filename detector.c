#include "detector.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <string.h>

/* TODO: implement the three functions described in detector.h.
 * Hints: count byte frequencies in a size_t[256] table,
 *        H = -sum(p * log2(p)) over bytes with p > 0,
 *        use lstat()/O_NOFOLLOW so symlinks are never followed. */

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t freq[256] = {0};

    for (size_t i = 0; i < len; i++)
    {
        freq[buf[i]]++;
    }

    double entropy = 0.0;

    for (int i = 0; i < 256; i++)
    {
        if (freq[i] > 0)
        {
            double p = (double)freq[i] / len;
            entropy -= p * log2(p);
        }
    }

    return entropy;
}

int looks_encrypted(const char *path, double threshold)
{
    struct stat st;

    if (path == NULL || lstat(path, &st) != 0)
        return -1;

    if (!S_ISREG(st.st_mode))
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW);

    if (fd < 0)
        return -1;

    size_t limit = 1024 * 1024;
    uint8_t *buf = malloc(limit);

    if (buf == NULL)
    {
        close(fd);
        return -1;
    }

    size_t total = 0;

    while (total < limit)
    {
        ssize_t n = read(fd, buf + total, limit - total);

        if (n < 0)
        {
            free(buf);
            close(fd);
            return -1;
        }

        if (n == 0)
            break;

        total += n;
    }

    close(fd);

    double entropy = shannon_entropy(buf, total);
    free(buf);

    if (total == 0)
        return 0;

    return entropy >= threshold ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    struct stat st;

    if (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode))
        return 0;

    DIR *dp = opendir(dir);

    if (dp == NULL)
        return 0;

    struct dirent *entry;
    size_t count = 0;

    while (count < max && (entry = readdir(dp)) != NULL)
    {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        size_t len = strlen(dir) + strlen(entry->d_name) + 2;

        char *path = malloc(len);

        if (path == NULL)
            break;

        snprintf(path, len, "%s/%s", dir, entry->d_name);

        if (looks_encrypted(path, threshold) == 1)
        {
            flagged[count] = path;
            count++;
        }
        else
        {
            free(path);
        }
    }

    closedir(dp);

    return count;
}
