/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The list of program images a config image carries in
 * etc/shirudo/images.json: which root hash goes by which name.
 */

#ifndef SHIRUDO_IMAGE_LIST_H
#define SHIRUDO_IMAGE_LIST_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/misc.h>

#define IMAGE_LIST_FORMAT	"shirudo.images.v1"
#define IMAGE_LIST_MAX_BYTES	8192u
/* Program images a config can list, and the size a name fits with its NUL. */
#define IMAGE_PROGRAMS_MAX	16
#define IMAGE_NAME_MAX		32
/*
 * Programs an image's entry can grant permissions by path, the size a path
 * fits with its NUL and the components it can have.
 */
#define IMAGE_ENTRY_PROGRAMS_MAX	16
#define IMAGE_PROGRAM_PATH_MAX		128
#define IMAGE_PROGRAM_PATH_DEPTH	16

/* What the list grants the program at path inside its image. */
struct image_program {
	char path[IMAGE_PROGRAM_PATH_MAX];
	__u64 permissions;
};

/*
 * external says that another task maps the image, an extension image the
 * system merges for one: init neither looks for it in the image cache nor
 * maps it.
 */
struct image_list_entry {
	char name[IMAGE_NAME_MAX];
	__u8 root_hash[32];
	bool external;
	struct image_program programs[IMAGE_ENTRY_PROGRAMS_MAX];
	size_t n_programs;
};

struct image_list {
	struct image_list_entry images[IMAGE_PROGRAMS_MAX];
	size_t n;
};

/* Lowercase letters, digits and inner hyphens, shorter than IMAGE_NAME_MAX. */
bool image_name_valid(const char *name, size_t len);
/*
 * The path of a file from the root of its image's file system: a slash
 * before each of 1 to IMAGE_PROGRAM_PATH_DEPTH components, none of them
 * empty, "." or "..", shorter than IMAGE_PROGRAM_PATH_MAX in all.
 */
bool image_program_path_valid(const char *path, size_t len);

/*
 * -EINVAL for a document that is malformed, of another format, or with an
 * image that lacks a valid name or a root hash of 64 lowercase digits,
 * whose external is no boolean, or whose programs name an invalid path, an
 * unknown permission, one twice or none; -EEXIST for a name or a root
 * hash listed twice and for a path named twice in one image; -E2BIG for
 * more than IMAGE_LIST_MAX_BYTES, IMAGE_PROGRAMS_MAX images or
 * IMAGE_ENTRY_PROGRAMS_MAX programs of one image.
 */
int image_list_parse(const char *json, size_t len, struct image_list *list);
/*
 * Whether both lists give the same names the same roots, say the same of
 * each on who maps it and grant the same paths of each the same, in any
 * order.
 */
bool image_list_equal(const struct image_list *a, const struct image_list *b);

/*
 * Add the images of more to list, which keeps its own: -EEXIST when one of
 * more has a name or a root hash that list holds already, with *clash that
 * image of more, and -E2BIG when the two hold more than IMAGE_PROGRAMS_MAX
 * images. list is as it was after either.
 */
int image_list_merge(struct image_list *list, const struct image_list *more,
		     const struct image_list_entry **clash);

/*
 * Add to list each image of more that it can take: one whose name and
 * root hash it does not hold yet, while it has room, and with
 * external_only one that is external alone. The images of more that it
 * leaves are returned in left, and their number.
 */
size_t image_list_take(struct image_list *list, const struct image_list *more,
		       bool external_only,
		       const struct image_list_entry *left[IMAGE_PROGRAMS_MAX]);

#endif /* SHIRUDO_IMAGE_LIST_H */
